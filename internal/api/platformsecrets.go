package api

import (
	"context"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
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

// settingKeyOf is the settings key whose secret the vault keeps under name
// in _platform ("" when none does). Such a name is set only through
// settings (sheerglass settings set <key>, PUT /v1/settings), which applies
// the system-setting rule; the secrets routes refuse it.
func settingKeyOf(name string) string {
	if settings.IsRepoPasswordName(name) {
		return "backup.targets"
	}
	for _, e := range settings.All() {
		if e.VaultName != "" && e.VaultName == name {
			return e.Key
		}
	}
	return ""
}

// refuseSettingsManaged refuses (KindInvalid) a _platform name a setting
// owns, naming the setting and its command, never a value.
func refuseSettingsManaged(name string) error {
	if key := settingKeyOf(name); key != "" {
		return serviceErr(KindInvalid, "%s is kept by the setting %s: set it with `sheerglass settings set %s` (PUT /v1/settings), not as a secret",
			name, key, key)
	}
	return nil
}

// handleSetPlatformSecret answers PUT /v1/platform/secrets/{name}
// (Service.SetPlatformSecret).
func (s *Server) handleSetPlatformSecret(w http.ResponseWriter, r *http.Request, p principal) {
	var req ValueRequest
	if !readJSON(w, r, &req) {
		return
	}
	notice, err := s.SetPlatformSecret(r.Context(), p.as(r.Context()), r.PathValue("name"), req.Value)
	if err != nil {
		serviceError(w, err)
		return
	}
	if notice != "" {
		w.Header().Set(noticeHeader, notice)
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetPlatformSecret stores or rotates one of the box's own platform secrets
// (the tunnel token, the password of the self-backup target) in the default
// organisation's _platform, whatever a's organisation is. It needs
// PermOperator. A name that is not (or not yet) a box secret is KindInvalid:
// it is an organisation's own; so is a name a setting owns (it is set with
// settings). It checks PermOperator itself: the old apps route, which needs
// only PermSecrets, reaches it. The local restic password cannot be replaced
// once it exists. The vault audits secret.set; the value is never audited.
// notice, when not empty, is for the answer.
func (s *Service) SetPlatformSecret(ctx context.Context, a Actor, name, value string) (notice string, err error) {
	ctx = a.with(ctx)
	if !a.Operator || IsPublic(ctx) {
		return "", serviceErr(KindForbidden, "forbidden: setting a box secret needs an operator on the private listener")
	}
	if err := checkSecretName(name); err != nil {
		return "", err
	}
	if value == "" {
		return "", serviceErr(KindInvalid, "secret value is empty")
	}
	if err := checkPlatformSecretValue(value); err != nil {
		return "", err
	}
	if err := refuseSettingsManaged(name); err != nil {
		return "", err
	}
	if err := refuseVerifierKey(name); err != nil {
		return "", err
	}
	def := s.settings.DefaultOrg()
	box, err := s.boxSecret(ctx, def, name)
	if err != nil {
		return "", err
	}
	if !box {
		return "", serviceErr(KindInvalid, "%s is not a box secret: the box's are %s and the password of the target backup.self_target names; "+
			"it is the organisation's own, set it with PUT %s{name} (sheerglass backup secret set): the control plane's backup password is set there "+
			"while no backup.self_target names its target; once one does it is the box's own, and only an operator replaces it here (sheerglass platform secret set)",
			name, ingress.TunnelTokenSecret, backupSecretRoute)
	}
	// The box's own secret, in the default organisation's _platform: the
	// operator check above is what admits a.
	vault := s.systemScope(def)
	if name == backup.LocalPasswordSecret {
		// Stored in the default organisation's vault, so checked (and the
		// refusal audited) there.
		inDef := a
		inDef.Org = def
		if notice, err = s.refuseLocalPasswordOverwrite(ctx, vault, inDef); err != nil {
			return "", err
		}
	}
	return notice, s.vault.Set(ctx, vault, backup.PlatformApp, name, value, a.Name)
}

// handleSetBackupSecret answers PUT /v1/backups/secrets/{name}
// (Service.SetBackupSecret).
func (s *Server) handleSetBackupSecret(w http.ResponseWriter, r *http.Request, p principal) {
	ctx, value, newApp, ok := readSecretBody(w, r)
	if !ok {
		return
	}
	if newApp {
		writeError(w, http.StatusBadRequest, "new_app is for an app's secret")
		return
	}
	notice, err := s.SetBackupSecret(ctx, p.as(ctx), r.PathValue("name"), value)
	if err != nil {
		serviceError(w, err)
		return
	}
	if notice != "" {
		w.Header().Set(noticeHeader, notice)
	}
	w.WriteHeader(http.StatusNoContent)
}

// SetBackupSecret stores or rotates one of a's organisation's own backup
// secrets (a target's password) in its _platform. It needs PermSecrets. A
// box secret is refused (KindForbidden): it is set at the platform route. A
// name a setting owns is refused (KindInvalid): it is set with settings,
// which applies the system-setting rule. The local restic password cannot
// be replaced once it exists. notice, when not empty, is for the answer.
func (s *Service) SetBackupSecret(ctx context.Context, a Actor, name, value string) (notice string, err error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.SecretsWrite); err != nil {
		return "", err
	}
	if err := checkSecretName(name); err != nil {
		return "", err
	}
	if ref, piped := secretRefOf(ctx); piped {
		if value != "" {
			return "", serviceErr(KindInvalid, "give a value or a reference to another secret (from), not both")
		}
		v, err := s.resolveRef(ctx, a, ref)
		if err != nil {
			return "", err
		}
		value, ctx = v, withoutSecretRef(ctx)
	}
	if value == "" {
		return "", serviceErr(KindInvalid, "secret value is empty")
	}
	if err := checkPlatformSecretValue(value); err != nil {
		return "", err
	}
	if err := refuseSettingsManaged(name); err != nil {
		return "", err
	}
	if err := refuseVerifierKey(name); err != nil {
		return "", err
	}
	box, err := s.boxSecret(ctx, a.Org, name)
	if err != nil {
		return "", err
	}
	if box {
		return "", serviceErr(KindForbidden, "forbidden: %s is a box secret; an operator sets it with PUT %s{name}", name, platformSecretRoute)
	}
	sc, err := s.scope(ctx, a, authz.SecretsWrite)
	if err != nil {
		return "", err
	}
	if name == backup.LocalPasswordSecret {
		if notice, err = s.refuseLocalPasswordOverwrite(ctx, sc, a); err != nil {
			return "", err
		}
	}
	return notice, s.vault.Set(ctx, sc, backup.PlatformApp, name, value, a.Name)
}

// platformSecretNotice is the notice of a set through the old apps route
// with app _platform: the route that applies to name for org now. A name a
// setting owns points at its settings command.
func (s *Service) platformSecretNotice(ctx context.Context, org, name string) string {
	if key := settingKeyOf(name); key != "" {
		return "platform secrets moved: " + name + " is kept by the setting " + key +
			": use `sheerglass settings set " + key + "` (PUT /v1/settings)"
	}
	route, cmd := backupSecretRoute, "sheerglass backup secret set "
	if box, err := s.boxSecret(ctx, org, name); err == nil && box {
		route, cmd = platformSecretRoute, "sheerglass platform secret set "
	}
	return "platform secrets moved: use `" + cmd + name + "` (PUT " + route + name + ")"
}
