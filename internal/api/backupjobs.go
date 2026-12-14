package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Backup planning. Every resource of an app is backed up by the agent of
// the node holding it, to the implicit "local" target and to the off-box
// target its spec names (or, when it names none, the one
// backup.offbox_default names). compose adds the jobs to each node's assignment
// with the targets' passwords, which are read from the vault before the
// deploy's transaction (the vault writes in its own).

// defaultOffbox is the key, in the targets backupTargets returns, of the
// target backup.offbox_default names: a resource whose spec names no
// backup.offbox (the empty name, which no target has) is backed up there
// too.
const defaultOffbox = ""

// localPasswordBytes is the random length of the local target's password.
const localPasswordBytes = 32

// backupTargets returns the targets jobs can use under snap, with their
// passwords: local and every configured target whose password secret is
// set, and under defaultOffbox the one backup.offbox_default names (if its
// password is set). With generate, local's password is generated on first use; without
// it, a local target without a password is left out (no deploy has made
// one, so no job uses it).
func (s *Service) backupTargets(ctx context.Context, org string, snap *settings.Snapshot, generate bool) (map[string]model.BackupTarget, error) {
	return s.backupTargetsIn(ctx, s.systemScope(org), snap, generate)
}

// backupTargetsIn is backupTargets through all, a handle on every app of
// the organisation (a transaction's, for a check that must hold with its
// writes: a move's).
func (s *Service) backupTargetsIn(ctx context.Context, all *store.Scoped, snap *settings.Snapshot, generate bool) (map[string]model.BackupTarget, error) {
	org := all.Org()
	out := map[string]model.BackupTarget{}
	var pw string
	var err error
	if generate {
		pw, err = s.vault.Generate(ctx, all, backup.PlatformApp, backup.LocalPasswordSecret, localPasswordBytes)
	} else {
		pw, err = s.vault.Resolve(ctx, all, backup.PlatformApp, backup.LocalPasswordSecret)
	}
	switch {
	case err == nil:
		out[backup.LocalTarget] = model.BackupTarget{Name: backup.LocalTarget, Repo: s.localRepo(org), Password: pw}
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	for _, t := range snap.Backup.Targets {
		pw, err := s.vault.Resolve(ctx, all, backup.PlatformApp, t.PasswordSecret)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[t.Name] = model.BackupTarget{Name: t.Name, Repo: t.Repo, Password: pw, Offbox: t.Offbox}
	}
	if t, ok := out[snap.Backup.OffboxDefault]; ok && snap.Backup.OffboxDefault != "" && t.Offbox {
		out[defaultOffbox] = t
	}
	return out, nil
}

// localRepo is org's local restic repository on a node (under its data
// root). Each organisation has its own, with its own password, since a
// node may be shared: the default organisation keeps backup.LocalRepo, the
// repository every node has had since before organisations shared nodes;
// any other has backups/restic-orgs/<org id>, beside it: never inside the
// default organisation's repository directory, which restic owns.
func (s *Service) localRepo(org string) string {
	if org == s.settings.DefaultOrg() {
		return backup.LocalRepo
	}
	return "backups/restic-orgs/" + org
}

// targetConf returns the target called name in snap's backup targets.
func targetConf(snap *settings.Snapshot, name string) (config.TargetConf, bool) {
	for _, t := range snap.Backup.Targets {
		if t.Name == name {
			return t, true
		}
	}
	return config.TargetConf{}, false
}

// checkOffbox returns why a's backup.offbox targets cannot be used under
// snap ("" if they can): not configured, not off-box, or without a password.
func checkOffbox(snap *settings.Snapshot, a *spec.App, targets map[string]model.BackupTarget) string {
	for _, rn := range slices.Sorted(maps.Keys(a.Resources)) {
		b := a.Resources[rn].Backup
		if b == nil || b.Off || b.Offbox == "" {
			continue
		}
		t, ok := targetConf(snap, b.Offbox)
		switch {
		case !ok:
			return fmt.Sprintf("resource %q: backup.offbox %q is not a configured backup target (add it with sheerglass settings set backup.targets=..., or Settings › Backups)", rn, b.Offbox)
		case !t.Offbox:
			return fmt.Sprintf("resource %q: backup.offbox %q is not an off-box target", rn, b.Offbox)
		}
		if _, ok := targets[b.Offbox]; !ok {
			return fmt.Sprintf("resource %q: backup target %q has no password: set the secret %s/%s first",
				rn, b.Offbox, backup.PlatformApp, t.PasswordSecret)
		}
	}
	return ""
}

// backupJobs returns the backup jobs of app's resources that fragment f
// holds, from app's latest spec. A resource whose off-box target is no
// longer usable keeps its local target only (the deploy that named it was
// checked). all is composition's handle (every app of the organisation).
//
// A job names the app by its data name (store.DataIdentity), never its
// current name: its tags (org=<org>,app=<data name>,resource=<r>), its dump
// name and its postgres user and database are the data's, which a rename
// or a move keeps. Its Org is the app's organisation now: the node files
// the job's results there, and that organisation's repository holds it.
func backupJobs(ctx context.Context, all *store.Scoped, app string, f *model.Assignment, targets map[string]model.BackupTarget) ([]model.BackupJob, error) {
	org := all.Org()
	raw, _, err := all.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a, err := spec.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("spec of %s: %w", app, err)
	}
	rec, _, err := recordedNames(ctx, all, app)
	if err != nil {
		return nil, err
	}
	id, err := all.AppData(ctx, app)
	if err != nil {
		return nil, fmt.Errorf("data identity of %s: %w", app, err)
	}
	var jobs []model.BackupJob
	for _, rn := range slices.Sorted(maps.Keys(a.Resources)) {
		r := a.Resources[rn]
		j := model.BackupJob{Org: org, App: id.Name, Resource: rn, Schedule: r.Backup.Schedule, Off: r.Backup.Off}
		switch {
		case r.Volume != nil:
			name, ok := findRecorded(rec, names.Volume, rn)
			i := slices.IndexFunc(f.Volumes, func(v model.VolumeSpec) bool { return ok && v.Name == name })
			if i < 0 {
				continue
			}
			j.Kind, j.Path, j.Owner = model.BackupVolume, f.Volumes[i].Path, f.Volumes[i].Owner
		case r.Postgres != "":
			i := labelled(f, resolve.LabelResource, rn)
			if i < 0 {
				continue
			}
			// The managed postgres user and database are the app's data
			// name. The container is reached by the name it runs under: its
			// old one until its rename is confirmed.
			j.Kind, j.Container, j.User, j.Database = model.BackupPostgres, runningName(f.Containers[i], rec), id.Name, id.Name
		default:
			continue
		}
		if !j.Off {
			j.Targets = []model.BackupTarget{targets[backup.LocalTarget]}
			// A spec without backup.offbox looks up defaultOffbox.
			if t, ok := targets[r.Backup.Offbox]; ok && t.Offbox {
				j.Targets = append(j.Targets, t)
			}
		}
		jobs = append(jobs, j)
	}
	return jobs, nil
}
