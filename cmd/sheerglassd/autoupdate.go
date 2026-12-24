package main

import (
	"context"
	"log"
	"path"
	"path/filepath"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// serverUpdatePaths returns the box-side update files for a server whose state
// directory is stateDir, or none when it is not the box's.
func serverUpdatePaths(stateDir string) api.UpdatePaths {
	if filepath.ToSlash(filepath.Clean(stateDir)) != path.Dir(defaultRequestFile) {
		return api.UpdatePaths{}
	}
	return api.UpdatePaths{Request: defaultRequestFile, Status: updateStateDir + "/" + statusName, Latest: updateStateDir + "/" + latestName, Security: updateStateDir + "/" + securityName, Skipped: updateStateDir + "/" + skippedName, OldBackups: updateStateDir + "/" + upgrade.OldBackupsNoteName, WentBack: updateStateDir + "/" + audit.WentBackFile,
		RecoveryKey:  updateStateDir + "/" + upgrade.RecoveryKeyNoteName,
		CheckRequest: checkRequestFile, CheckUnit: units.Dir + "/" + units.CheckPath, Check: updateStateDir + "/" + checkRunName, CheckLock: updateStateDir + "/" + checkLockName,
		ReleaseConfig: config.DefaultReleaseFile, Lock: upgrade.LockFile}
}

// autoUpdater is what the automatic patch update loop calls.
type autoUpdater interface {
	AutoUpdate(ctx context.Context, org string) (string, error)
}

// runAutoUpdates asks svc for an automatic patch update after first, then
// every every, until ctx ends. A failure is logged and tried again later.
func runAutoUpdates(ctx context.Context, svc autoUpdater, org string, first, every time.Duration) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if v, err := svc.AutoUpdate(ctx, org); err != nil {
			log.Printf("sheerglassd: automatic update: %v", err)
		} else if v != "" {
			log.Printf("sheerglassd: automatic update: requested %s", v)
		}
		t.Reset(every)
	}
}
