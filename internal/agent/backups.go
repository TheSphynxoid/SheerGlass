package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// EnableBackups makes the agent run its assignment's backup jobs with
// restic r: on their schedules, weekly checks and the control plane's
// on-demand requests and imports (fetched each poll cycle), one at a time,
// reporting every result. Imports read sources through the runtime's
// ExportFrom and copy directories with the host rsync (RsyncPath). Call it
// before Run, after DataRoot, RsyncPath and ImportRoots are set.
func (a *Agent) EnableBackups(r *backup.Restic) {
	s := backup.NewScheduler(r, a.Runtime, a.DataRoot, a.StateDir, a.reportBackup)
	s.WriteFile = WriteFileAtomic
	s.Logf = a.logf
	s.Export = a.Runtime
	s.Rsync = a.Rsync
	if s.Rsync == nil {
		path := a.RsyncPath
		if path == "" {
			path = backup.DefaultRsyncPath
		}
		s.Rsync = backup.ExecRunner{Path: path, AllowSymlinkFollow: a.BackupAllowSymlinkFollow}
	}
	s.ReportImport = a.reportImport
	s.ImportRoots = a.ImportRoots
	s.JobTimeout = a.BackupTimeout
	s.LongJobTimeout = a.BackupLongTimeout
	// An import or a restore writes only where no container's volume is
	// around or inside (the runtime lists what its containers bind).
	if b, ok := a.Runtime.(interface {
		BoundVolumeDirs(ctx context.Context) ([]string, error)
	}); ok {
		s.BoundDirs = b.BoundVolumeDirs
	}
	a.backups = s
}

// backupKeysMissing is the backends of the current assignment's backup
// targets whose access keys the agent's environment lacks (nil with backups
// off): the control plane words what to do about it.
func (a *Agent) backupKeysMissing() []string {
	if a.backups == nil || a.current == nil {
		return nil
	}
	var repos []string
	for _, j := range a.current.Backups {
		for _, t := range j.Targets {
			repos = append(repos, t.Repo)
		}
	}
	return a.backups.Restic.MissingKeySchemes(repos)
}

// reportImport sends one import result within ReportTimeout.
func (a *Agent) reportImport(ctx context.Context, r backup.ImportResult) error {
	if a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		defer cancel()
	}
	return reportError(a.Client.ReportImport(ctx, a.NodeID, r))
}

// reportBackup sends one backup result within ReportTimeout. The result
// names its job's organisation (Org, set by the scheduler from the job), so
// a node several organisations share reports each result to its own. A
// server older than the field (a box rolled back from A2b) refuses it for
// strict decoding: this run then stops sending it and the result goes on
// without it.
func (a *Agent) reportBackup(ctx context.Context, r backup.Result) error {
	if a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		defer cancel()
	}
	if a.orgRefused.Load() {
		r.Org = ""
	}
	err := a.Client.BackupResult(ctx, a.NodeID, r)
	var ae *api.Error
	if err != nil && r.Org != "" && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
		strings.Contains(ae.Message, `unknown field "org"`) {
		a.orgRefused.Store(true)
		a.logf("sheerglass-agent: the server is older than a backup result's org and refused it; it is not sent again until the agent restarts")
		r.Org = ""
		err = a.Client.BackupResult(ctx, a.NodeID, r)
	}
	return reportError(err)
}

// fetchBackupRequests queues the control plane's pending on-demand runs
// and imports.
func (a *Agent) fetchBackupRequests(ctx context.Context) {
	if a.backups == nil {
		return
	}
	if a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		defer cancel()
	}
	reqs, err := a.Client.BackupRequests(ctx, a.NodeID)
	if err != nil {
		if ctx.Err() == nil {
			a.logf("sheerglass-agent: fetch backup requests: %v", err)
		}
		return
	}
	for _, r := range reqs {
		a.backups.Request(r)
	}
}

// setBackupJobs hands as's backup jobs to the scheduler.
// The scheduler gets the passwords opened (it keeps them in memory only).
// Jobs whose passwords cannot be opened leave the previous jobs in place.
func (a *Agent) setBackupJobs(as *model.Assignment) {
	if a.backups == nil {
		return
	}
	opened, err := a.openAssignment(as)
	if err != nil {
		a.logf("sheerglass-agent: backup jobs of generation %d not set: %v", as.Generation, err)
		return
	}
	a.backups.SetJobs(opened.Backups)
}

// runBackups starts the scheduler, if enabled; the returned func waits for
// it to stop once ctx ends.
func (a *Agent) runBackups(ctx context.Context) (wait func()) {
	if a.backups == nil {
		return func() {}
	}
	// Each backup, check, import, restore and prune holds the work lock
	// shared, so image cleanup never runs during one.
	a.backups.Hold = a.work.shared
	// A tool's text (pg_dump's, restic's) loses the held assignment's
	// secret values too, opened for that error only.
	a.backups.Secrets = a.heldSecretValues
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.backups.Run(ctx)
	}()
	return func() { <-done }
}

// reportError marks a result the control plane refused for good (a 4xx
// other than 408 and 429) as backup.ErrRejected, so the scheduler drops it
// instead of retrying it ahead of every later result.
func reportError(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 &&
		ae.Status != http.StatusRequestTimeout && ae.Status != http.StatusTooManyRequests {
		return fmt.Errorf("%w: %v", backup.ErrRejected, err)
	}
	return err
}

// heldSecretValues opens the held assignment's secret env values, for one
// error's text; the caller keeps nothing. Safe from any goroutine: the held
// assignment is never changed in place and the ring has its own lock.
func (a *Agent) heldSecretValues() ([]string, error) {
	held := a.heldAssignment()
	if held == nil {
		return nil, nil
	}
	opened, err := a.openAssignment(held)
	if err != nil {
		return nil, err
	}
	return secretEnvValues(opened), nil
}
