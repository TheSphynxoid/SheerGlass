package api

import (
	"context"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

// The platform's secrets (backup.PlatformApp, "_platform"). Two owners share
// the name:
//   - the box's own, in the default organisation only: the tunnel token and
//     the password secret of the backup target backup.self_target names. They
//     are set at PUT /v1/platform/secrets/{name} and need PermOperator;
//   - an organisation's own backup target passwords, set at
//     PUT /v1/backups/secrets/{name} with that organisation's PermSecrets, so
//     no organisation loses its backups.
// Which a name is follows the current settings, not a stored flag. The old
// route PUT /v1/apps/_platform/secrets/{name} keeps working this release: it
// applies whichever rule fits and answers with a notice naming the new route.

// noticeHeader carries a plain-text notice, never a secret, that the CLI
// prints to stderr as "notice: <text>".
const noticeHeader = "Sheerglass-Notice"

const (
	platformSecretRoute = "/v1/platform/secrets/"
	backupSecretRoute   = "/v1/backups/secrets/"
)

// boxSecret reports whether name in org is one of the box's own platform
// secrets: org is the default organisation and name is the tunnel token or
// the password secret of the target backup.self_target names now.
func (s *Service) boxSecret(ctx context.Context, org, name string) (bool, error) {
	if org != s.settings.DefaultOrg() {
		return false, nil
	}
	if name == ingress.TunnelTokenSecret {
		return true, nil
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return false, err
	}
	t, ok := backup.SelfTargetConf(snap.Backup)
	return ok && t.PasswordSecret == name, nil
}

// handleSetPlatformSecret answers PUT /v1/platform/secrets/{name}
// (Service.SetPlatformSecret).
func (s *Server) handleSetPlatformSecret(w http.ResponseWriter, r *http.Request, p principal) {
	var req ValueRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.SetPlatformSecret(r.Context(), p.as(r.Context()), r.PathValue("name"), req.Value); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetPlatformSecret stores or rotates one of the box's own platform secrets
// (the tunnel token, the password of the self-backup target) in the default
// organisation's _platform, whatever a's organisation is. It needs
// PermOperator. A name that is not (or not yet) a box secret is KindInvalid:
// it is an organisation's own. The vault audits secret.set; the value is
// never audited.
func (s *Service) SetPlatformSecret(ctx context.Context, a Actor, name, value string) error {
	ctx = a.with(ctx)
	if !a.Perms.Has(PermOperator) {
		return serviceErr(KindForbidden, "forbidden: %s is a box secret; setting it needs an operator", name)
	}
	if err := checkSecretName(name); err != nil {
		return err
	}
	if value == "" {
		return serviceErr(KindInvalid, "secret value is empty")
	}
	def := s.settings.DefaultOrg()
	box, err := s.boxSecret(ctx, def, name)
	if err != nil {
		return err
	}
	if !box {
		return serviceErr(KindInvalid, "%s is not a box secret: the box's are %s and the password of the target backup.self_target names; "+
			"it is the organisation's own, set it with PUT %s{name} (sheerglass backup secret set): the control plane's backup password is set there "+
			"while no backup.self_target names its target; once one does it is the box's own, and only an operator replaces it here (sheerglass platform secret set)",
			name, ingress.TunnelTokenSecret, backupSecretRoute)
	}
	return s.vault.Set(ctx, def, backup.PlatformApp, name, value, a.Name)
}

// handleSetBackupSecret answers PUT /v1/backups/secrets/{name}
// (Service.SetBackupSecret).
func (s *Server) handleSetBackupSecret(w http.ResponseWriter, r *http.Request, p principal) {
	var req ValueRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.SetBackupSecret(r.Context(), p.as(r.Context()), r.PathValue("name"), req.Value); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetBackupSecret stores or rotates one of a's organisation's own backup
// secrets (a target's password) in its _platform. It needs PermSecrets. A
// box secret is refused (KindForbidden): it is set at the platform route.
// The local restic password cannot be replaced once it exists.
func (s *Service) SetBackupSecret(ctx context.Context, a Actor, name, value string) error {
	ctx = a.with(ctx)
	if err := needSecrets(a); err != nil {
		return err
	}
	if err := checkSecretName(name); err != nil {
		return err
	}
	if value == "" {
		return serviceErr(KindInvalid, "secret value is empty")
	}
	box, err := s.boxSecret(ctx, a.Org, name)
	if err != nil {
		return err
	}
	if box {
		return serviceErr(KindForbidden, "forbidden: %s is a box secret; an operator sets it with PUT %s{name}", name, platformSecretRoute)
	}
	if name == backup.LocalPasswordSecret {
		if err := s.refuseLocalPasswordOverwrite(ctx, a); err != nil {
			return err
		}
	}
	return s.vault.Set(ctx, a.Org, backup.PlatformApp, name, value, a.Name)
}

// platformSecretNotice is the notice of a set through the old apps route
// with app _platform: the route that applies to name for org now.
func (s *Service) platformSecretNotice(ctx context.Context, org, name string) string {
	route, cmd := backupSecretRoute, "sheerglass backup secret set "
	if box, err := s.boxSecret(ctx, org, name); err == nil && box {
		route, cmd = platformSecretRoute, "sheerglass platform secret set "
	}
	return "platform secrets moved: use `" + cmd + name + "` (PUT " + route + name + ")"
}
