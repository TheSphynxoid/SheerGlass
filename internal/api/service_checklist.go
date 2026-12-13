package api

import (
	"context"
	"database/sql"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	sgregistry "github.com/TheSphynxoid/sheerglass/internal/registry"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// ChecklistItem is one step of the first-run checklist. ID is one of
// settings.ChecklistIDs; Explain says why the step matters and Link is the
// page where it is done. Dismissed items are the ones the owner skipped
// (ui.checklist.dismissed); Dismissable is false for the domain and
// registry item.
type ChecklistItem struct {
	ID, Title, Explain, Link string
	Done, Dismissed          bool
	Dismissable              bool
}

// Checklist is org's first-run checklist, in settings.ChecklistIDs order:
//   - domain-registry: domain and registry both set;
//   - recovery-key: the recovery key confirmed;
//   - cloudflare: cloudflare.enabled with the account, the zone and the
//     token all set (the settings snapshot refuses "on" without them, so
//     this is the snapshot's own rule); only in the default organisation,
//     the one that may turn Cloudflare on;
//   - offbox-backup: backup.self_target names an off-box target;
//   - telemetry: telemetry.enabled;
//   - registry-login: at least one node, and every node reports its Docker
//     logged in to the registry (a node that reports false or nothing, or
//     no node at all, leaves it open);
//   - first-app: any deployment is done, of the apps a may read (app.read).
//
// The other items are the organisation's setup (its settings and nodes):
// a principal without org.read at organisation scope (an app-scoped
// member, say) gets the first-app item alone, never dismissed.
func (s *Service) Checklist(ctx context.Context, a Actor) ([]ChecklistItem, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	var deployed bool
	if err := sc.Q().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND state=@state)`,
		sql.Named("state", DeployDone)).Scan(&deployed); err != nil {
		return nil, err
	}
	firstApp := ChecklistItem{
		Title:   "Deploy your first app",
		Explain: "Deploy an app with sheerglass deploy.",
		Link:    "/apps", Done: deployed,
	}
	if !a.Holds(authz.OrgRead) {
		firstApp.ID = settings.ChecklistFirstApp
		firstApp.Dismissable = settings.ChecklistDismissable(settings.ChecklistFirstApp)
		return []ChecklistItem{firstApp}, nil
	}
	org := sc.Org()
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	nodes, err := s.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	loggedIn := len(nodes) > 0
	for _, n := range nodes {
		if n.RegistryLogin == nil || !*n.RegistryLogin {
			loggedIn = false
		}
	}
	if snap.RegistryTokenSet && (snap.RegistryUser != "" || registryIsGHCR(snap.Registry)) {
		loggedIn = true // every node pulls with the pull token
	}
	_, offbox := backup.SelfTargetConf(snap.Backup)
	cf := snap.Cloudflare

	items := map[string]ChecklistItem{
		settings.ChecklistDomainRegistry: {
			Title:   "Set your domain and registry",
			Explain: "Set the domain your apps are served under and the registry your images are pushed to. Deploys are refused until both are set.",
			Link:    "/settings/general", Done: snap.Domain != "" && snap.Registry != "",
		},
		settings.ChecklistRecoveryKey: {
			Title:   "Confirm the recovery key",
			Explain: "The recovery key is the only way to decrypt your secrets and backups if this machine is lost. Store it off the box, then run sheerglass recovery-key confirm, or press Confirm stored.",
			Link:    "/settings/backups", Done: snap.RecoveryKeyConfirmed,
		},
		settings.ChecklistCloudflare: {
			Title:   "Connect Cloudflare",
			Explain: "Cloudflare creates tunnel routes and DNS records for exposed domains at deploy time. Without it, apps deploy but are not reachable from the internet.",
			Link:    "/settings/cloudflare",
			Done:    cf.Enabled && cf.AccountID != "" && len(cf.Zones) > 0 && cf.TokenSet,
		},
		settings.ChecklistOffboxBackup: {
			Title:   "Back up the control plane off the box",
			Explain: "SheerGlass's own state (settings, secrets, history) lives on this box. Back it up to an off-box target so a lost machine can be rebuilt.",
			Link:    "/backups", Done: offbox,
		},
		settings.ChecklistTelemetry: {
			Title:   "Turn on telemetry",
			Explain: "Telemetry collects metrics and logs, which fill the CPU and memory columns and the Logs and metrics page.",
			Link:    "/settings/telemetry", Done: snap.TelemetryEnabled,
		},
		settings.ChecklistRegistryLogin: {
			Title:   "Log every node in to the registry",
			Explain: "Set a registry pull token in Settings, or run docker login on each node.",
			Link:    "/settings/general", Done: loggedIn,
		},
		settings.ChecklistFirstApp: firstApp,
	}
	out := make([]ChecklistItem, 0, len(settings.ChecklistIDs))
	for _, id := range settings.ChecklistIDs {
		if id == settings.ChecklistCloudflare && org != s.settings.DefaultOrg() {
			// Only the box's organisation turns Cloudflare on (cloudflare):
			// elsewhere the step could never be done.
			continue
		}
		it := items[id]
		it.ID = id
		it.Dismissable = settings.ChecklistDismissable(id)
		it.Dismissed = slices.Contains(snap.ChecklistDismissed, id)
		out = append(out, it)
	}
	return out, nil
}

// registryIsGHCR reports whether the registry setting is on ghcr.io.
func registryIsGHCR(reg string) bool {
	h, err := sgregistry.Host(reg)
	return err == nil && h == "ghcr.io"
}
