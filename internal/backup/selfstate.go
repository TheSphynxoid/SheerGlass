package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The control plane's own state is recorded as this app and resource.
const (
	SelfApp      = PlatformApp
	SelfResource = "state"
	// selfFile is the database's file name in its snapshots.
	selfFile = "sheerglass-state.db"
	// SelfCopyPrefix starts the name of the folder of a run's copy, in the
	// state folder; a random number follows. It is gone when the run ends, but
	// not when the server is killed during one: a start removes it then.
	SelfCopyPrefix = "self-backup-"
)

// SelfCopyFiles is every file that a run can have in its folder.
var SelfCopyFiles = []string{selfFile, selfFile + "-wal", selfFile + "-shm", selfFile + "-journal", recoveryPasswordFile}

// NoSelfBackup is what status shows first when the control plane's state
// has no off-box backup target.
const NoSelfBackup = "SheerGlass state: not backed up off-box"

// selfStaleAfter is when a successful self backup is old enough to warn.
const selfStaleAfter = 25 * time.Hour

// SelfTargetConf returns the target named by backup.self_target if it is
// configured and off-box.
func SelfTargetConf(c config.BackupConf) (config.TargetConf, bool) {
	if c.SelfTarget == "" {
		return config.TargetConf{}, false
	}
	for _, t := range c.Targets {
		if t.Name == c.SelfTarget {
			return t, t.Offbox
		}
	}
	return config.TargetConf{}, false
}

// SelfStatus is the status line of the control plane's own backup to
// target ("" when none is usable), given its latest run (nil if none).
func SelfStatus(target string, last *Result, now time.Time) string {
	switch {
	case target == "":
		return NoSelfBackup
	case last == nil:
		return fmt.Sprintf("SheerGlass state: off-box backup to %s has not run yet", target)
	case !last.OK:
		return fmt.Sprintf("SheerGlass state: off-box backup to %s failed at %s: %s", target,
			last.At.Format(time.RFC3339), last.Error)
	case now.Sub(last.At) > selfStaleAfter:
		return fmt.Sprintf("SheerGlass state: last backed up off-box to %s at %s, over a day ago", target,
			last.At.Format(time.RFC3339))
	}
	return fmt.Sprintf("SheerGlass state: backed up off-box to %s at %s", target, last.At.Format(time.RFC3339))
}

// Self backup states (SelfState).
const (
	SelfProtected = "protected" // backed up off-box within the stale threshold
	SelfNone      = "none"      // no off-box self target
	SelfFailed    = "failed"    // the latest run failed
	SelfStale     = "stale"     // the latest run succeeded, over a day ago
	SelfNever     = "never"     // a target, but no run yet
)

// SelfState is the state SelfStatus describes, from the same inputs.
func SelfState(target string, last *Result, now time.Time) string {
	switch {
	case target == "":
		return SelfNone
	case last == nil:
		return SelfNever
	case !last.OK:
		return SelfFailed
	case now.Sub(last.At) > selfStaleAfter:
		return SelfStale
	}
	return SelfProtected
}

// SelfBackedUp reports whether the control plane's state is backed up
// off-box to target ("" when none is usable), given its latest run (nil if
// none): a run that succeeded within the stale threshold SelfStatus warns
// of.
func SelfBackedUp(target string, last *Result, now time.Time) bool {
	return target != "" && last != nil && last.OK && now.Sub(last.At) <= selfStaleAfter
}

// Self backs up the control plane's state database: a consistent copy
// (Store.Backup) in a private temp directory, streamed to restic and
// removed.
type Self struct {
	Store   *store.Store
	Restic  *Restic
	TempDir string // where the copy is made (the state dir)
	// Master is the vault's master key: the recovery key's password on
	// the target's repository is derived from it (SelfRecoveryPassword).
	Master []byte
	// Retired is the folder of the recovery keys that rotations of the master
	// key retired (RetireRecoveryKey): the state folder. "" takes none off.
	Retired string
	// MasterNext is the next master key while a rotation of it is unfinished
	// (nil otherwise). The database's keys may be wrapped by either, so the
	// repository gets the recovery key of both: whichever key a snapshot's
	// database needs also opens the repository.
	MasterNext []byte
	Org        string // the org the runs are recorded and tagged under
	// Target returns the off-box target with its password; nil, nil when
	// none is configured. Its errors never carry the password.
	Target func(ctx context.Context) (*model.BackupTarget, error)
	// TargetName names the configured self target, so a run that fails
	// before Target resolves it is still recorded under it.
	TargetName string
	// Record stores and audits a run.
	Record func(ctx context.Context, r Result) error
	Now    func() time.Time
	Logf   func(format string, args ...any)

	pruneMu   sync.Mutex
	lastPrune map[string]time.Time // by repoKey; since this process started
}

// SelfPruneEvery is how often the control plane prunes its target's
// repository after a backup (the first backup after a start prunes too).
const SelfPruneEvery = 7 * 24 * time.Hour

func (s *Self) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Self) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Once backs the state up now and records the result. It reports false,
// recording nothing, when no off-box target is configured.
func (s *Self) Once(ctx context.Context) (Result, bool) {
	t, err := s.Target(ctx)
	if t == nil && err == nil {
		return Result{}, false
	}
	r := Result{App: SelfApp, Resource: SelfResource, Target: s.TargetName, Kind: KindBackup}
	if t != nil {
		r.Target = t.Name
		var size int64
		size, err = s.backup(ctx, *t)
		r.SizeBytes = size
	}
	r.OK, r.At = err == nil, s.now().UTC()
	if err != nil {
		var pws []string
		if t != nil {
			pws = append(pws, t.Password)
		}
		for _, m := range [][]byte{s.Master, s.MasterNext} {
			if pw, perr := SelfRecoveryPassword(m); m != nil && perr == nil {
				pws = append(pws, pw)
			}
		}
		err = scrub(err, pws...)
		r.Error = err.Error()
		s.logf("sheerglassd: backup of the state database failed: %s", r.Error)
	}
	if rerr := s.Record(ctx, r); rerr != nil {
		s.logf("sheerglassd: record state backup: %v", rerr)
	}
	return r, true
}

func (s *Self) backup(ctx context.Context, t model.BackupTarget) (int64, error) {
	if err := s.Restic.CheckWritable(t); err != nil {
		return 0, err
	}
	dir, err := os.MkdirTemp(s.TempDir, SelfCopyPrefix)
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	db := filepath.Join(dir, selfFile)
	if err := s.Store.Backup(ctx, db); err != nil {
		return 0, fmt.Errorf("copy state database: %w", err)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		return 0, err
	}
	f, err := os.Open(db)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	tags := Tags(s.Org, SelfApp, SelfResource)
	if err := s.Restic.Run(ctx, t, []string{"backup", "--stdin", "--stdin-filename", selfFile, "--tag", tags}, f, nil); err != nil {
		return 0, err
	}
	if err := s.Restic.Retain(ctx, t, tags); err != nil {
		return 0, err
	}
	s.prune(ctx, t)
	// A backup the recovery key cannot open is no use once the box is
	// lost: the run fails until the repository has the recovery key.
	for _, m := range [][]byte{s.Master, s.MasterNext} {
		if m == nil {
			continue
		}
		if err := s.ensureRecoveryKey(ctx, t, dir, m); err != nil {
			return 0, err
		}
	}
	s.removeRetired(ctx, t)
	return s.Restic.Size(ctx, t, tags)
}

// prune prunes t's repository when it was not pruned within
// SelfPruneEvery. A failure is logged, not the backup's: the snapshot is
// stored, and the next backup tries again.
func (s *Self) prune(ctx context.Context, t model.BackupTarget) {
	rk := s.Restic.keyOf(t)
	s.pruneMu.Lock()
	defer s.pruneMu.Unlock()
	if last, ok := s.lastPrune[rk]; ok && s.now().Sub(last) < SelfPruneEvery && !s.now().Before(last) {
		return
	}
	if err := s.Restic.Prune(ctx, t); err != nil {
		s.logf("sheerglassd: prune of target %s failed: %s", t.Name, scrub(err, t.Password))
		return
	}
	if s.lastPrune == nil {
		s.lastPrune = map[string]time.Time{}
	}
	s.lastPrune[rk] = s.now()
}

// Run backs the state up on schedule (a standard cron expression, local
// time) until ctx ends.
func (s *Self) Run(ctx context.Context, schedule string) error {
	sched, err := cron.ParseStandard(schedule)
	if err != nil {
		return fmt.Errorf("backup schedule %q: %w", schedule, err)
	}
	for {
		next := sched.Next(s.now())
		if next.IsZero() {
			// It never fires (the 30th of February): no backup, rather
			// than one at every turn.
			s.logf("sheerglassd: backup schedule %q never fires: the state is not backed up on a schedule", schedule)
			<-ctx.Done()
			return ctx.Err()
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		if _, ran := s.Once(ctx); !ran {
			s.logf("sheerglassd: %s (set backup.self_target to an off-box target)", NoSelfBackup)
		}
	}
}
