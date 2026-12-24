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
//
// A password that can't be opened is refused: set again, it can.
func (s *Service) backupTargetsIn(ctx context.Context, all *store.Scoped, snap *settings.Snapshot, generate bool) (map[string]model.BackupTarget, error) {
	out, damaged, err := s.readTargets(ctx, all, snap, generate)
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Values(damaged)) {
		secret := backup.LocalPasswordSecret
		if t, ok := targetConf(snap, name); ok && name != backup.LocalTarget {
			secret = t.PasswordSecret
		}
		return nil, serviceErr(KindConflict, "the password of the backup target %s is stored but can't be read: set the secret %s/%s again, with the same value",
			name, backup.PlatformApp, secret)
	}
	return out, nil
}

// readTargets is backupTargetsIn with the targets whose password can't be
// opened listed apart, so that they stop no other organisation: damaged has
// each one's name under the key out would have it.
func (s *Service) readTargets(ctx context.Context, all *store.Scoped, snap *settings.Snapshot, generate bool) (out map[string]model.BackupTarget, damaged map[string]string, err error) {
	org := all.Org()
	damaged = map[string]string{}
	out = map[string]model.BackupTarget{}
	var pw string
	if generate {
		pw, err = s.vault.Generate(ctx, all, backup.PlatformApp, backup.LocalPasswordSecret, localPasswordBytes)
	} else {
		pw, err = s.vault.Resolve(ctx, all, backup.PlatformApp, backup.LocalPasswordSecret)
	}
	switch {
	case err == nil:
		out[backup.LocalTarget] = model.BackupTarget{Name: backup.LocalTarget, Repo: s.localRepo(org), Password: pw}
	case unreadable(err):
		damaged[backup.LocalTarget] = backup.LocalTarget
	case !errors.Is(err, store.ErrNotFound):
		return nil, nil, err
	}
	for _, t := range snap.Backup.Targets {
		pw, err := s.vault.Resolve(ctx, all, backup.PlatformApp, t.PasswordSecret)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if unreadable(err) {
			damaged[t.Name] = t.Name
			if t.Offbox && t.Name == snap.Backup.OffboxDefault {
				damaged[defaultOffbox] = t.Name
			}
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		out[t.Name] = model.BackupTarget{Name: t.Name, Repo: t.Repo, Password: pw, Offbox: t.Offbox}
	}
	if t, ok := out[snap.Backup.OffboxDefault]; ok && snap.Backup.OffboxDefault != "" && t.Offbox {
		out[defaultOffbox] = t
	}
	return out, damaged, nil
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

// jobInputs is what backupJobs needs beside the app: the node and the store
// it is composed in, the organisation's targets (orgInputs), and where what is
// carried over is noted.
type jobInputs struct {
	st      *store.Store
	nodeID  string
	targets map[string]model.BackupTarget
	damaged map[string]string
	unread  bool // the organisation's settings can't be read
	kept    *carried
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
//
// With a latest spec or settings that can't be read the jobs are the stored
// assignment's; so is a target whose password can't be.
func backupJobs(ctx context.Context, all *store.Scoped, app string, f *model.Assignment, in jobInputs) ([]model.BackupJob, error) {
	org := all.Org()
	raw, _, err := all.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if unreadable(err) {
		in.kept.specs = append(in.kept.specs, app)
	}
	if unreadable(err) || (err == nil && in.unread) {
		jobs, cerr := carriedJobs(ctx, in.st, all, app, in.nodeID, f, in.kept)
		if cerr != nil {
			return nil, fmt.Errorf("the spec or the settings behind the backup jobs of %s: %w", app, errors.Join(err, cerr))
		}
		return jobs, nil
	}
	if err != nil {
		return nil, err
	}
	a, err := spec.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("spec of %s: %w", app, err)
	}
	rec, _, err := recordedNames(ctx, in.st, all, app)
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
			local := in.targets[backup.LocalTarget]
			if name, bad := in.damaged[backup.LocalTarget]; bad {
				t, ok, err := carriedTarget(ctx, in.st, in.nodeID, j, name, in.kept)
				if err == nil && !ok {
					err = errNotCarried{"the backup job of " + j.App + "/" + rn + " has no local target in it"}
				}
				if err != nil {
					return nil, fmt.Errorf("backup password of target %s: %w", name, err)
				}
				local = t
			}
			j.Targets = []model.BackupTarget{local}
			// A spec without backup.offbox looks up defaultOffbox.
			if name, bad := in.damaged[r.Backup.Offbox]; bad && name != backup.LocalTarget {
				t, ok, err := carriedTarget(ctx, in.st, in.nodeID, j, name, in.kept)
				if err != nil {
					return nil, fmt.Errorf("backup password of target %s: %w", name, err)
				}
				if ok { // not yet on the node: it is once the password is set again
					j.Targets = append(j.Targets, t)
				}
			} else if t, ok := in.targets[r.Backup.Offbox]; ok && t.Offbox {
				j.Targets = append(j.Targets, t)
			}
		}
		jobs = append(jobs, j)
	}
	return jobs, nil
}
