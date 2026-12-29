package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/jsonin"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Saving settings. A save changes one group; how it takes effect depends
// on the group's kind (settings.Apply):
//   - live (General): read from the snapshot at each request;
//   - next deploy (Sizes): read by each deploy;
//   - recompose (Ingress, Public entry, Telemetry): the nodes that hold the platform
//     containers, before or after the save, are recomposed;
//   - reconnect (Cloudflare): the client is rebuilt from the snapshot at
//     its next use;
//   - reschedule (Backups): Options.Reschedule restarts the control
//     plane's backup on the new schedule (default org only), and the nodes
//     holding apps are recomposed, so their backup jobs follow the targets.
// A dry run validates and reports the same effects, computed by the same
// code, and changes nothing. The latest failed apply of each group is kept
// in memory until the group's next good apply, and Status warns of it.

// SettingsRequest is a save of one group's settings: setting key to its
// JSON value (null resets a key to its default).
type SettingsRequest struct {
	Values map[string]json.RawMessage `json:"values"`
	// AcceptStop names the app domains the box serves itself that the
	// save may stop (SettingsResult.Stops, as a dry run or the web UI's
	// preview showed them): turning direct mode off, or moving
	// public.hostname in direct mode, is refused while it
	// would stop any domain this list does not name.
	AcceptStop []string `json:"accept_stop,omitempty"`
}

// SettingsResult is what a save did (or, with DryRun, would do): one
// sentence per effect, and warnings about what could not be applied.
type SettingsResult struct {
	Group    string   `json:"group"`
	Effects  []string `json:"effects"`
	Warnings []string `json:"warnings,omitempty"`
	DryRun   bool     `json:"dry_run"`
	// Stops are the app domains the box serves itself that the save stops
	// (turning direct mode off, or moving public.hostname in direct mode):
	// the save needs accept_stop for them.
	Stops []string `json:"stops,omitempty"`
}

// Effect sentences.
const (
	effectLive       = "Takes effect now."
	effectNextDeploy = "Applies to deploys from now on; running apps keep their limits until redeployed."
	effectReconnect  = "Cloudflare calls use the new account and zone from now on."
	effectCFOff      = "Cloudflare is off."
	// effectDirectApps and effectDirectAppsGone: direct mode turned on
	// (with the cap, directCapOf) or off; effectDirectCFOn and
	// effectDirectCFOff: the default organisation's Cloudflare turned on or
	// off in direct mode, which moves no name by itself (directroutes.go).
	effectDirectApps = "The box also serves each app domain whose A (or AAAA) records all point at it, at most %d of each organisation; " +
		"SheerGlass writes no such record, and looks the names up every 5 minutes."
	effectDirectAppsGone = "The app domains the box served itself stop answering there: point their records at the tunnel (with Cloudflare on) before."
	effectDirectCFOn     = "SheerGlass publishes each app domain's tunnel route and record now, never over a record it did not write; " +
		"the box keeps serving a name itself until its record no longer points at the box."
	effectDirectCFOff = "Each app domain keeps its tunnel route; the box serves a name itself once its A (or AAAA) record points at the box."
	effectNoSchedule  = "The control plane backup schedule takes effect when sheerglassd restarts."
	effectNoJobs      = "No node holds backup jobs to replan."
	effectTunnel      = "Tunnel routes and DNS follow at the next deploy."
	effectNoNode      = "No registered node runs these containers."
	effectNoPreview   = "Replaces the stored token, which can't be read; what changes on the box can't be told before."
)

// effectNextBackup is the effect of a reschedule: the next run of the
// control plane's backup, in the box's local time.
func effectNextBackup(at time.Time) string {
	return "Next state backup " + at.Local().Format("Mon 2 Jan 15:04 MST") + "."
}

// SaveSettings validates a save of one group's settings for a.Org and
// reports its effects. A dry run stops there. Otherwise the save is
// committed, the org's snapshot swapped and the group applied once, all
// under the org's save lock (settings.Store.Save), so concurrent saves
// apply in commit order. Invalid values, a save spanning groups and a
// save of server settings (Ingress, Telemetry) by an org other than the
// default one are KindInvalid. A failed apply leaves the save in place, is
// reported as a warning and is kept for Status until the group's next
// good apply. Neither the result nor any error carries a secret value.
func (s *Service) SaveSettings(ctx context.Context, a Actor, req SettingsRequest, dryRun bool) (SettingsResult, error) {
	ctx = a.with(ctx)
	if s.ss == nil {
		return SettingsResult{}, errors.New("settings: this server stores no settings")
	}
	if len(req.Values) == 0 {
		return SettingsResult{}, serviceErr(KindInvalid, "nothing to save: values is empty")
	}
	if err := refuseHiddenOnPublic(ctx, req.Values); err != nil {
		return SettingsResult{}, err
	}
	for _, k := range slices.Sorted(maps.Keys(req.Values)) {
		if e, ok := settings.Lookup(k); ok && e.Scope == settings.ScopeServer && a.Org != s.settings.DefaultOrg() {
			return SettingsResult{}, serviceErr(KindInvalid,
				"%s: server settings belong to the default org; save them there", k)
		}
	}
	if err := checkExtraRisky(req.Values); err != nil {
		return SettingsResult{}, err
	}
	// The dry run compares with the settings as they are now; a save
	// compares with the snapshot it replaces, read under the save lock.
	cur, err := s.snapshot(ctx, a.Org)
	if unreadable(err) {
		// The save that repairs it. The checks below take what can't be read
		// for a change: a target or a login that is sent somewhere else.
		var sc *store.Scoped
		if sc, err = s.scope(ctx, a, authz.SettingsWrite); err == nil {
			cur, _, err = s.ss.Repairing(ctx, sc)
		}
	}
	if err != nil {
		return SettingsResult{}, err
	}
	if err := s.checkSystemSave(ctx, a, req.Values, cur); err != nil {
		return SettingsResult{}, err
	}
	if !dryRun && backupDestinationChanged(req.Values, cur) {
		// Backups carry the apps' data, and the control plane's the state
		// and its recovery key, to where the new destination says
		// (needProof).
		if err := s.needProof(ctx, a); err != nil {
			return SettingsResult{}, err
		}
	}
	sc, err := s.scope(ctx, a, authz.SettingsWrite)
	if err != nil {
		return SettingsResult{}, err
	}
	if err := s.checkCloudflareOn(a.Org, req.Values); err != nil {
		return SettingsResult{}, err
	}
	proposed, _, err := s.ss.Propose(ctx, sc, req.Values)
	if err != nil {
		return SettingsResult{}, settingsError(err)
	}
	if err := s.checkMailHost(ctx, a.Org, req.Values, cur, proposed); err != nil {
		return SettingsResult{}, err
	}
	if err := checkMailPassword(req.Values, cur, proposed); err != nil {
		return SettingsResult{}, err
	}
	if err := checkPullToken(req.Values, cur, proposed); err != nil {
		return SettingsResult{}, err
	}
	if err := s.checkTailnetKey(ctx, req.Values, cur, proposed); err != nil {
		return SettingsResult{}, err
	}
	if _, ok := req.Values["ingress.edge_subnet"]; ok && s.publicListen != "" {
		if err := CheckPublicListen(s.publicListen, proposed.Ingress.EdgeSubnet); err != nil {
			return SettingsResult{}, serviceErr(KindInvalid,
				"ingress.edge_subnet: %v; the public listener is bound by public_listen in sheerglassd.yaml, so change that and run `sheerglassd install-units` first", err)
		}
	}
	if err := s.checkVerifyPortSave(req.Values, proposed.Ingress); err != nil {
		return SettingsResult{}, err
	}
	if err := s.checkRoutePortSave(ctx, a.Org, req.Values, proposed); err != nil {
		return SettingsResult{}, err
	}
	if crossesBoundary(req.Values) {
		// Checked again under boundaryMu, with the save.
		if err := s.settingsBoundary(ctx, a.Org, req.Values, cur, proposed); err != nil {
			return SettingsResult{}, err
		}
	}
	g := saveGroup(req.Values)
	keys := slices.Sorted(maps.Keys(req.Values))
	if g == settings.GroupPublic {
		if err := s.checkPublicSave(ctx, a.Org, keys, proposed); err != nil {
			return SettingsResult{}, err
		}
	}
	res := SettingsResult{Group: string(g), DryRun: dryRun}
	var kept []string
	if res.Stops, kept, err = s.directStops(ctx, a.Org, cur, proposed); err != nil {
		return SettingsResult{}, err
	}
	if !dryRun && !stopsAccepted(res.Stops, req.AcceptStop) {
		return SettingsResult{}, stopsRefusal(res.Stops, req.AcceptStop)
	}
	out, err := s.applyGroup(ctx, a.Org, g, keys, cur, proposed, true)
	if _, given := req.Values["public.dns01_token"]; given && unreadable(err) {
		// The preview composes with the stored token, which this save replaces.
		// Any other value that can't be read is named as itself.
		e, _ := settings.Lookup("public.dns01_token")
		if _, terr := s.vault.Resolve(ctx, sc, settings.PlatformApp, e.VaultName); unreadable(terr) {
			out, err = applied{effects: []string{effectNoPreview}}, nil
		}
	}
	if err != nil {
		return SettingsResult{}, err
	}
	res.Effects, res.Warnings = out.effects, out.warnings
	// What the tailnet pair does beside its recompose's effects
	// (tailnet.go): a key kept, or, in a preview, a new secret's stop.
	pairNotes, err := s.tailnetSaveNotes(ctx, a.Org, req.Values, cur, proposed, dryRun)
	if err != nil {
		return SettingsResult{}, err
	}
	res.Warnings = appendNew(res.Warnings, pairNotes...)
	if len(res.Stops) > 0 && dryRun {
		res.Warnings = append(res.Warnings, stopsText(res.Stops))
	}
	if dryRun {
		return res, nil
	}
	if h := s.beforeSettingsSave.Load(); h != nil {
		(*h)()
	}
	// The dry run's effects stand for a save that changes nothing (no
	// apply runs); otherwise the apply's own effects replace them. The
	// apply's failure (or its absence) is recorded under the save lock, so
	// the latest apply of the group wins. The apply runs on a context the
	// client cannot cancel (it keeps the actor and source): once the save
	// has committed, a closed tab or a Ctrl-C must not leave it unapplied.
	ran := false
	// The system check runs again under the save lock, against the
	// snapshot the save replaces: a save that changed backup.self_target
	// since the check above cannot let this one through.
	if crossesBoundary(req.Values) {
		// Held to the save's end, so its check and its commit are one step
		// for another organisation's zones save, and for a revoke of the
		// default organisation's grant (RevokeNodeGrant).
		s.boundaryMu.Lock()
		defer s.boundaryMu.Unlock()
	}
	check := func(old *settings.Snapshot) error {
		if err := s.checkSystemSave(ctx, a, req.Values, old); err != nil {
			return err
		}
		// Under the save lock: a domain the box began serving since the
		// check above, or since the preview the acceptance names, is not
		// stopped unnamed.
		stops, err := s.directStopsKept(ctx, a.Org, old, proposed, kept)
		if err != nil {
			return err
		}
		if !stopsAccepted(stops, req.AcceptStop) {
			return stopsRefusal(stops, req.AcceptStop)
		}
		res.Stops = stops
		// Against the settings as they are now: a password or token saved
		// since the check above is not sent elsewhere by this save.
		if err := checkMailPassword(req.Values, old, proposed); err != nil {
			return err
		}
		if err := checkPullToken(req.Values, old, proposed); err != nil {
			return err
		}
		if err := s.checkTailnetKey(ctx, req.Values, old, proposed); err != nil {
			return err
		}
		if crossesBoundary(req.Values) {
			return s.settingsBoundary(ctx, a.Org, req.Values, old, proposed)
		}
		return nil
	}
	saved, changes, err := s.ss.SaveChecked(ctx, a.Name, sc, req.Values, s.settings, check, func(old, snap *settings.Snapshot, _ []settings.Change) {
		ran = true
		if h := s.afterSettingsCommit.Load(); h != nil {
			(*h)()
		}
		// A new control server: the device joins it with the key saved.
		s.tailnetServerChanged(context.WithoutCancel(ctx), a.Org, old, snap)
		s.tailnetStatesRepaired(context.WithoutCancel(ctx), a.Org, req.Values)
		out, applyErr := s.applyGroup(context.WithoutCancel(ctx), a.Org, g, keys, old, snap, false)
		res.Effects, res.Warnings = out.effects, out.warnings
		if applyErr != nil {
			// The settings are saved; what failed is applying them now.
			log.Printf("sheerglassd: api: apply the %s settings of %s: %v", g, a.Org, applyErr)
			out.failed = fmt.Sprintf(
				"the %s settings are saved but could not be applied now (see the server log); "+
					"they apply when you save the %s settings again or restart sheerglassd",
				g.Title(), g.Title())
			res.Effects = []string{}
			res.Warnings = append(res.Warnings, out.failed)
		}
		s.setApplyFailure(a.Org, g, out.failed)
	})
	if err != nil {
		return SettingsResult{}, settingsError(err)
	}
	if ran {
		res.Warnings = appendNew(res.Warnings, pairNotes...)
	}
	if err := s.auditOperatorValues(ctx, a, g, changes); err != nil {
		// The save is committed; its own entry names the keys.
		log.Printf("sheerglassd: api: the platform log entry of a %s settings save of %s: %v", g, a.Org, err)
	}
	if ran && len(res.Stops) > 0 {
		res.Effects = append(res.Effects, stopsEffect(res.Stops))
	}
	if len(saved.Unread) > 0 {
		res.Effects = []string{}
		res.Warnings = append(res.Warnings, "saved, but it takes effect only once these settings, which can't be read, are saved again too: "+strings.Join(saved.Unread, ", "))
		return res, nil
	}
	if !ran && g == settings.GroupPublic && proposed.Public.Mode != settings.PublicOff {
		// Saving the same values changes nothing, so no apply ran; for the
		// public entry it is how a failed publish is retried (publishing is
		// idempotent).
		cur, err := s.snapshot(ctx, a.Org)
		if err != nil {
			return SettingsResult{}, err
		}
		out, applyErr := s.applyGroup(context.WithoutCancel(ctx), a.Org, g, keys, cur, cur, false)
		res.Effects, res.Warnings = out.effects, out.warnings
		if applyErr != nil {
			// As in the save's own apply: the settings are stored, so a
			// failed apply is a warning and a recorded failure.
			log.Printf("sheerglassd: api: apply the %s settings of %s: %v", g, a.Org, applyErr)
			out.failed = fmt.Sprintf(
				"the %s settings are saved but could not be applied now (see the server log); "+
					"they apply when you save the %s settings again or restart sheerglassd",
				g.Title(), g.Title())
			res.Effects = []string{}
			res.Warnings = append(res.Warnings, out.failed)
		}
		s.setApplyFailure(a.Org, g, out.failed)
	}
	return res, nil
}

// hiddenOnPublic reports whether setting e is left out on the public
// listener (ctx came in on it): a server setting is the box's own, and the
// box is run from the private listener. There it is neither listed, read,
// previewed nor saved, and answers as an unknown key.
func hiddenOnPublic(ctx context.Context, e settings.Entry) bool {
	return e.Scope == settings.ScopeServer && IsPublic(ctx)
}

// refuseHiddenOnPublic refuses, on the public listener, a save naming a
// server setting, in the words the settings store refuses an unknown key
// with (each such key, and every unknown one, in key order).
func refuseHiddenOnPublic(ctx context.Context, values map[string]json.RawMessage) error {
	if !IsPublic(ctx) {
		return nil
	}
	var errs []error
	hidden := false
	for _, k := range slices.Sorted(maps.Keys(values)) {
		e, ok := settings.Lookup(k)
		if ok && hiddenOnPublic(ctx, e) {
			hidden = true
		}
		if !ok || hiddenOnPublic(ctx, e) {
			errs = append(errs, fmt.Errorf("settings: %s: unknown setting", k))
		}
	}
	if !hidden {
		return nil // an unknown key alone is refused where it always is
	}
	return &ServiceError{Kind: KindInvalid, Message: errors.Join(errs...).Error()}
}

// boundaryKeys are the settings whose save is checked against other
// organisations' state (settingsBoundary).
var boundaryKeys = []string{"cloudflare.zones", "ingress.node", "telemetry.node", "public.hostname"}

// crossesBoundary reports whether values saves a boundary key.
func crossesBoundary(values map[string]json.RawMessage) bool {
	return slices.ContainsFunc(boundaryKeys, func(k string) bool { _, ok := values[k]; return ok })
}

// settingsBoundary refuses a save of values by org that would reach into
// another organisation: outside the default organisation, any zone in
// cloudflare.zones (KindInvalid; an empty list saves, to clear old ones);
// in the default organisation, a zone another organisation lists
// (zoneBoundary, KindConflict: operators and its admins see its zones),
// or a zones save dropping a zone that holds a host an operator assigned
// to another organisation (assignedZoneDropped), or a public.hostname
// assigned to another organisation (KindConflict, naming none); and an
// ingress.node or telemetry.node naming a registered node none of
// whose name is granted to the default organisation, or whose grant to it
// awaits an owner's approval of the node's key (KindConflict: the box's
// platform runs under its approved grant). cur is the snapshot the save
// replaces, proposed the one it makes.
func (s *Service) settingsBoundary(ctx context.Context, org string, values map[string]json.RawMessage, cur, proposed *settings.Snapshot) error {
	def := s.settings.DefaultOrg()
	if _, ok := values["cloudflare.zones"]; ok {
		if org != def {
			// Cloudflare is the default organisation's: another lists no
			// zone, and its refusal says nothing of who manages which.
			if len(proposed.Cloudflare.Zones) > 0 {
				return serviceErr(KindInvalid, "%s", zonesOutsideDefault)
			}
		} else {
			msg, err := s.zoneBoundary(ctx, org, cur.Cloudflare.Zones, proposed.Cloudflare.Zones)
			if err != nil {
				return err
			}
			if msg != "" {
				return serviceErr(KindConflict, "%s", msg)
			}
			// A zone holding an assigned host stays while the assignment
			// does (AssignHost holds boundaryMu too).
			if msg, err = s.assignedZoneDropped(ctx, cur.Cloudflare.Zones, proposed.Cloudflare.Zones); err != nil {
				return err
			}
			if msg != "" {
				return serviceErr(KindConflict, "%s", msg)
			}
		}
	}
	if _, ok := values["public.hostname"]; ok && org == def {
		// The public entry's record is the default organisation's to
		// write: never onto a host assigned to another organisation.
		if h := hostname.Canonical(proposed.Public.Hostname); h != "" {
			held, ok, err := s.st.HostHolder(ctx, h)
			if err != nil {
				return err
			}
			if ok && held.Org != def {
				return serviceErr(KindConflict, "public.hostname: %s", assignedElsewhere(h))
			}
		}
	}
	var all, granted []store.Node
	for _, k := range []struct{ key, node string }{
		{"ingress.node", proposed.Ingress.Node}, {"telemetry.node", proposed.Telemetry.Node}} {
		if _, ok := values[k.key]; !ok || k.node == "" {
			continue
		}
		if all == nil {
			var err error
			if all, err = s.st.AllNodes(ctx); err != nil {
				return err
			}
			if granted, err = s.st.Nodes(ctx, def); err != nil {
				return err
			}
		}
		named := func(n store.Node) bool { return n.Name == k.node }
		if i := slices.IndexFunc(granted, named); i >= 0 && granted[i].GrantHeld {
			// The box's platform goes only where the grant is approved
			// (platformGranted): saved now, it would leave the node it is
			// on and run nowhere until the approval.
			return serviceErr(KindConflict, "%s: node %s's grant to the default organisation awaits an owner's approval of its key; "+
				"an owner of the default organisation approves it first (sheerglass nodes approve-key %s <key id>, or the Nodes page)",
				k.key, k.node, k.node)
		}
		// A name no node has yet saves; it takes effect once a node of
		// that name is granted to the default organisation (boxNodes).
		if !slices.ContainsFunc(all, named) || slices.ContainsFunc(granted, named) {
			continue
		}
		o, err := s.st.Org(ctx, def)
		if err != nil {
			return err
		}
		return serviceErr(KindConflict, "%s: node %s is not granted to the default organisation, whose grant carries the box's platform; "+
			"an operator grants it first with sheerglass platform nodes grant %s %s", k.key, k.node, k.node, o.Slug)
	}
	return nil
}

// cloudflareOnOutsideDefault refuses turning Cloudflare on outside the
// default organisation. It is the same for every such organisation and
// names none of them, nor any zone.
const cloudflareOnOutsideDefault = "cloudflare.enabled: only the box's organisation uses Cloudflare for now; " +
	"an operator assigns this organisation a hostname in the box's zones (sheerglass platform hosts assign <host> --to <slug>)"

// checkCloudflareOn refuses a save by org, outside the default
// organisation, that sets cloudflare.enabled to true (KindInvalid): its
// Cloudflare would publish to a tunnel no connector serves (cloudflare).
// false, and every other Cloudflare key, save as before; a value that is
// not a bool is left to Propose to refuse.
func (s *Service) checkCloudflareOn(org string, values map[string]json.RawMessage) error {
	raw, ok := values["cloudflare.enabled"]
	if !ok || org == s.settings.DefaultOrg() {
		return nil
	}
	var on bool
	if jsonin.Decode(raw, &on) == nil && on {
		return serviceErr(KindInvalid, "%s", cloudflareOnOutsideDefault)
	}
	return nil
}

// zonesOutsideDefault refuses a cloudflare.zones save with zones outside
// the default organisation.
const zonesOutsideDefault = "cloudflare.zones: managed zones are set in the default organisation; " +
	"ask an operator to assign hosts (sheerglass platform hosts assign)"

// checkSystemSave refuses a save that touches what the installation runs on
// unless a holds the operator flag: a system setting (settings.Entry.IsSystem),
// and in the default organisation a change to the backup target entry that
// holds the control plane's own backup (the one backup.self_target names now
// or in this save). cur is the org's current snapshot. The refusal is
// audited as settings.refused in a's organisation with the key only, never a
// value; a value that does not decode is left for Propose to report.
func (s *Service) checkSystemSave(ctx context.Context, a Actor, values map[string]json.RawMessage, cur *settings.Snapshot) error {
	if a.Operator {
		return nil
	}
	def := s.settings.DefaultOrg()
	refuse := func(key, format string, args ...any) error {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "settings.refused", Target: key,
			Data: map[string]any{"key": key}}); err != nil {
			return fmt.Errorf("api: audit settings refusal: %w", err)
		}
		return serviceErr(KindForbidden, format, args...)
	}
	for _, k := range slices.Sorted(maps.Keys(values)) {
		if e, ok := settings.Lookup(k); ok && e.IsSystem(a.Org, def) {
			return refuse(k, "%s is a system setting: saving it needs an operator", k)
		}
	}
	rawTargets, ok := values["backup.targets"]
	if !ok {
		return nil
	}
	// Read once, as the store will read it: a value the checks would read
	// otherwise than the store (a key given twice, "repo" and "REPO") is
	// refused here, not left to the store.
	var saved []config.TargetConf
	if string(rawTargets) != "null" {
		if err := jsonin.Decode(rawTargets, &saved); err != nil {
			return serviceErr(KindInvalid, "backup.targets: %s", strings.TrimPrefix(err.Error(), "json: "))
		}
	}
	if a.Org == def {
		if err := s.checkSelfTargetSave(saved, values, cur, refuse); err != nil {
			return err
		}
	}
	// A target's repository is what every node's backup agent (root)
	// connects to and writes, with the node's own credentials: in any
	// organisation, a new repository needs an operator. A target kept with
	// the repository it has (sent back masked, or as stored) may change
	// otherwise, and any target may be removed.
	for _, t := range saved {
		i := slices.IndexFunc(cur.Backup.Targets, func(o config.TargetConf) bool { return o.Name == t.Name })
		if i < 0 || (t.Repo != cur.Backup.Targets[i].Repo && t.Repo != settings.MaskRepo(cur.Backup.Targets[i].Repo)) {
			return refuse("backup.targets",
				"backup.targets: target %s: a target's repository decides what every node's backup agent connects to: adding or changing one needs an operator", t.Name)
		}
	}
	return nil
}

// backupDestinationChanged reports whether values send backups somewhere
// they did not go: a backup target that is new or has another repository
// (one sent back masked, or as stored, is the same), or another
// backup.self_target. A value that can't be read counts as a change.
func backupDestinationChanged(values map[string]json.RawMessage, cur *settings.Snapshot) bool {
	if raw, ok := values["backup.self_target"]; ok {
		var v string
		if json.Unmarshal(raw, &v) != nil || v != cur.Backup.SelfTarget {
			return true
		}
	}
	raw, ok := values["backup.targets"]
	if !ok || string(raw) == "null" {
		return false
	}
	var saved []config.TargetConf
	if jsonin.Decode(raw, &saved) != nil {
		return true
	}
	for _, t := range saved {
		i := slices.IndexFunc(cur.Backup.Targets, func(o config.TargetConf) bool { return o.Name == t.Name })
		if i < 0 || (t.Repo != cur.Backup.Targets[i].Repo && t.Repo != settings.MaskRepo(cur.Backup.Targets[i].Repo)) {
			return true
		}
	}
	return false
}

// checkSelfTargetSave refuses, in the default organisation, a save of
// backup.targets (saved) that changes the entry holding the control
// plane's own backup: the one backup.self_target names now (cur) or in
// this save (values).
func (s *Service) checkSelfTargetSave(saved []config.TargetConf, values map[string]json.RawMessage, cur *settings.Snapshot, refuse func(key, format string, args ...any) error) error {
	var names []string
	if cur.Backup.SelfTarget != "" {
		names = append(names, cur.Backup.SelfTarget)
	}
	if raw, ok := values["backup.self_target"]; ok {
		var n string
		if string(raw) != "null" && jsonin.Decode(raw, &n) == nil && n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	find := func(ts []config.TargetConf, name string) (config.TargetConf, bool) {
		i := slices.IndexFunc(ts, func(t config.TargetConf) bool { return t.Name == name })
		if i < 0 {
			return config.TargetConf{}, false
		}
		return ts[i], true
	}
	for _, n := range names {
		old, hadOld := find(cur.Backup.Targets, n)
		now, hasNow := find(saved, n)
		if hasNow && hadOld && now.Repo == settings.MaskRepo(old.Repo) {
			now.Repo = old.Repo // sent back masked: it keeps the stored one
		}
		if hadOld != hasNow || !reflect.DeepEqual(old, now) {
			return refuse("backup.targets",
				"backup.targets: the target %s holds the control plane's backup: changing it needs an operator", n)
		}
	}
	return nil
}

// applied is what applying a group did: its effects, its warnings, and
// failed, why it could not be applied ("" when it was).
type applied struct {
	effects, warnings []string
	failed            string
}

// applyFailures records, per org, the latest failed apply of each group,
// and a recompose that failed at start (RecomposeStale).
type applyFailures struct {
	mu    sync.Mutex
	m     map[string]map[settings.Group]string
	start map[string]string
}

// startFailure is the warning of a recompose that failed at start: which
// group's settings it was applying is not known, and only the next start's
// recompose (of every node) clears it.
const startFailure = "Applying saved platform settings at start failed; see the server log. Fix the cause and restart sheerglassd."

// setStartFailure records msg as org's failed recompose at start; ""
// clears it.
func (s *Service) setStartFailure(org, msg string) {
	f := &s.applyFailed
	f.mu.Lock()
	defer f.mu.Unlock()
	if msg == "" {
		delete(f.start, org)
		return
	}
	if f.start == nil {
		f.start = map[string]string{}
	}
	f.start[org] = msg
}

// setApplyFailure records msg as the failed apply of org's group g; ""
// clears it.
func (s *Service) setApplyFailure(org string, g settings.Group, msg string) {
	f := &s.applyFailed
	f.mu.Lock()
	defer f.mu.Unlock()
	if msg == "" {
		delete(f.m[org], g)
		return
	}
	if f.m == nil {
		f.m = map[string]map[settings.Group]string{}
	}
	if f.m[org] == nil {
		f.m[org] = map[settings.Group]string{}
	}
	f.m[org][g] = msg
}

// applyWarnings are org's failed applies, in group display order, each
// keyed by its group's first key, then a failed recompose at start (no key).
func (s *Service) applyWarnings(org string) []Warning {
	f := &s.applyFailed
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Warning
	for _, g := range settings.Groups() {
		msg, ok := f.m[org][g]
		if !ok {
			continue
		}
		var key string
		if ks := settings.GroupKeys(g); len(ks) > 0 {
			key = ks[0]
		}
		out = append(out, Warning{Kind: WarnSettingApply, Message: msg, Key: key})
	}
	if msg, ok := f.start[org]; ok {
		out = append(out, Warning{Kind: WarnSettingApply, Message: msg})
	}
	return out
}

// settingsError maps a refused save to KindInvalid; other errors stay
// internal.
func settingsError(err error) error {
	if errors.Is(err, settings.ErrInvalid) {
		return &ServiceError{Kind: KindInvalid, Message: err.Error()}
	}
	return err
}

// saveGroup is the group of values' keys (validated by Propose: one group).
func saveGroup(values map[string]json.RawMessage) settings.Group {
	for k := range values {
		if e, ok := settings.Lookup(k); ok {
			return e.Group
		}
	}
	return ""
}

// applyGroup applies group g, whose keys were saved, changed from the
// settings old to cur; with dryRun it changes nothing and reports what it
// would do. A dry run and a save share this code.
func (s *Service) applyGroup(ctx context.Context, org string, g settings.Group, keys []string, old, cur *settings.Snapshot, dryRun bool) (applied, error) {
	switch g {
	case settings.GroupGeneral:
		return applied{effects: []string{effectLive}}, nil
	case settings.GroupSizes:
		return applied{effects: []string{effectNextDeploy}}, nil
	case settings.GroupNotify:
		// Read at each delivery.
		return applied{effects: []string{effectLive}}, nil
	case settings.GroupCleanup:
		// Each node's agent reads the policy before each cleanup.
		return applied{effects: []string{effectLive}}, nil
	case settings.GroupCloudflare:
		// The client is built from the snapshot at its next use
		// (clientsFor), so the swap is the whole apply.
		effect := effectReconnect
		if !cur.Cloudflare.Enabled {
			effect = effectCFOff
		}
		if org == s.settings.DefaultOrg() && s.directMode(cur) && old.Cloudflare.Enabled != cur.Cloudflare.Enabled {
			// In direct mode a name is served where its record points
			// (directroutes.go): off, the tunnel keeps its routes; on,
			// the names are published now, as a deploy does.
			if !cur.Cloudflare.Enabled {
				return applied{effects: []string{effect, effectDirectCFOff}}, nil
			}
			a := applied{effects: []string{effect, effectDirectCFOn}}
			if !dryRun {
				a.warnings = s.publishDirectTunnel(ctx, cur)
			}
			return a, nil
		}
		return applied{effects: []string{effect}}, nil
	case settings.GroupBackups:
		if !slices.ContainsFunc(keys, func(k string) bool {
			e, ok := settings.Lookup(k)
			return ok && e.Apply == settings.ApplyReschedule
		}) {
			return applied{effects: []string{effectLive}}, nil // backup.recovery_key_confirmed
		}
		return s.applyBackups(ctx, org, cur, dryRun)
	case settings.GroupIngress:
		return s.applyRecompose(ctx, org, "ingress.node", old, cur, []string{old.Ingress.Node, cur.Ingress.Node}, dryRun)
	case settings.GroupPublic:
		return s.applyPublic(ctx, org, old, cur, dryRun)
	case settings.GroupTailnet:
		// The tailnet pair runs on the ingress node.
		return s.applyRecompose(ctx, org, "ingress.node", old, cur, []string{cur.Ingress.Node}, dryRun)
	case settings.GroupTelemetry:
		return s.applyRecompose(ctx, org, "telemetry.node", old, cur, []string{old.Telemetry.Node, cur.Telemetry.Node}, dryRun)
	}
	return applied{}, fmt.Errorf("settings: no apply for group %q", g)
}

// applyRecompose recomposes the nodes named in nodes: those that hold the
// saved group's containers (ingress or telemetry) under old or cur, each
// with every organisation's apps on it and the box's platform. A dry run
// composes under cur (org's settings) and rolls back. (A telemetry node that follows
// the ingress node is the ingress node, so an Ingress save covers it.)
// When it recreates or removes containers of other organisations' apps,
// its effects say so, and a save tells each of those organisations in its
// own log (tellOtherOrgs); key names the saved group's node setting.
func (s *Service) applyRecompose(ctx context.Context, org, key string, old, cur *settings.Snapshot, nodes []string, dryRun bool) (applied, error) {
	var names []string
	for _, n := range nodes {
		if n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	// The ingress and telemetry nodes are the box's: named among every
	// node of the box.
	registered, err := s.st.AllNodes(ctx)
	if err != nil {
		return applied{}, err
	}
	var ids []string
	for _, name := range names {
		for _, n := range registered {
			if n.Name == name {
				ids = append(ids, n.ID)
			}
		}
	}
	var effects []string
	var nes []NodeEffect
	if dryRun {
		nes, err = s.recompose(ctx, ids, map[string]*settings.Snapshot{org: cur}, true)
	} else {
		nes, err = s.recompose(ctx, ids, nil, false)
	}
	if err != nil {
		return applied{}, err
	}
	for _, e := range nes {
		effects = append(effects, e.Text())
	}
	// The tailnet pair made anew stops the tailnet's routes alone.
	pairWarnings := pairStopNotes(nes)
	if len(nes) == 0 {
		effects = append(effects, effectNoNode)
	}
	if line := othersEffect(org, nes); line != "" {
		effects = append(effects, line)
		if !dryRun {
			s.tellOtherOrgs(ctx, org, key, nes)
		}
	}
	if n := cur.Telemetry.Node; n != "" && n != old.Telemetry.Node {
		effects = append(effects, fmt.Sprintf("Apps on %s get the telemetry env at their next deploy.", n))
	}
	if old.Ingress.Node != cur.Ingress.Node {
		effects = append(effects, effectTunnel)
	}
	return applied{effects: effects, warnings: pairWarnings}, nil
}

// othersEffect is the effect line of a recompose, saved by org, that
// recreates or removes containers of other organisations' apps (nes's
// others), or "" when it touches none: how many, of how many
// organisations, and that each is told in its log.
func othersEffect(org string, nes []NodeEffect) string {
	containers, orgs := 0, map[string]bool{}
	for _, e := range nes {
		for o, cs := range e.others {
			if o != org {
				containers += len(cs)
				orgs[o] = true
			}
		}
	}
	if containers == 0 {
		return ""
	}
	whose := "1 other organisation's apps"
	if len(orgs) > 1 {
		whose = fmt.Sprintf("%d other organisations' apps", len(orgs))
	}
	return fmt.Sprintf("This restarts %s of %s, once: each organisation is told in its audit log (node.platform_recompose).",
		plural(containers, "container"), whose)
}

// tellOtherOrgs writes node.platform_recompose to the log of each
// organisation other than org whose containers nes recreates or removes,
// one entry per node, as the box (no person of another organisation is
// named): the setting key that caused it, and that organisation's own
// containers alone. The change is made: a failed append is logged.
func (s *Service) tellOtherOrgs(ctx context.Context, org, key string, nes []NodeEffect) {
	for _, e := range nes {
		others := slices.Sorted(maps.Keys(e.others))
		for _, o := range others {
			if o == org {
				continue
			}
			cs := slices.Clone(e.others[o])
			slices.Sort(cs)
			if _, err := s.log.Append(ctx, audit.Entry{OrgID: o, Actor: actorBox, Action: "node.platform_recompose", Target: e.Node,
				Data: map[string]any{"setting": key, "containers": cs,
					"why": "the box's settings (" + key + ") changed, and a node's containers are set as one, so these restart once"}}); err != nil {
				log.Printf("sheerglassd: api: audit node.platform_recompose on %s: %v", e.Node, err)
			}
		}
	}
}

// applyBackups restarts the control plane's backup on cur's schedule (the
// default org's only: the control plane's state is its) and recomposes
// every node holding a fragment of org's apps, so their backup jobs follow
// cur's targets. A failed restart is a warning; the jobs are replanned
// regardless.
func (s *Service) applyBackups(ctx context.Context, org string, cur *settings.Snapshot, dryRun bool) (applied, error) {
	var out applied
	if org == s.settings.DefaultOrg() {
		var rerr error
		if s.reschedule != nil && !dryRun {
			rerr = s.reschedule(org, cur.Backup.Schedule)
		}
		switch {
		case s.reschedule == nil:
			out.effects = append(out.effects, effectNoSchedule)
		case rerr != nil:
			log.Printf("sheerglassd: api: reschedule the backup of %s: %v", org, rerr)
			out.failed = "the control plane backup could not be rescheduled (see the server log); " +
				"its new schedule takes effect when sheerglassd restarts"
			out.warnings = append(out.warnings, out.failed)
		default:
			sched, err := cron.ParseStandard(cur.Backup.Schedule)
			if err != nil {
				return applied{}, fmt.Errorf("backup schedule: %w", err)
			}
			if next := sched.Next(time.Now()); !next.IsZero() {
				out.effects = append(out.effects, effectNextBackup(next))
			}
		}
	}
	ids, err := s.fragmentNodes(ctx, org)
	if err != nil {
		return applied{}, err
	}
	var nes []NodeEffect
	if dryRun {
		nes, err = s.recompose(ctx, ids, map[string]*settings.Snapshot{org: cur}, true)
	} else {
		nes, err = s.recompose(ctx, ids, nil, false)
	}
	if err != nil {
		return applied{}, err
	}
	for _, e := range nes {
		out.effects = append(out.effects, e.Text())
	}
	if len(out.effects) == 0 {
		out.effects = append(out.effects, effectNoJobs)
	}
	return out, nil
}

// fragmentNodes returns the ids of org's nodes that hold a fragment of one
// of its apps, by node name. Recomposing them recomposes every
// organisation's apps on them too: a node's assignment is one.
func (s *Service) fragmentNodes(ctx context.Context, org string) ([]string, error) {
	frags, err := fragmentRows(ctx, s.systemScope(org)) // their places only
	if err != nil {
		return nil, err
	}
	held := map[string]bool{}
	for _, f := range frags {
		held[f.node] = true
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(nodes, func(a, b store.Node) int { return strings.Compare(a.Name, b.Name) })
	var ids []string
	for _, n := range nodes {
		if held[n.ID] {
			ids = append(ids, n.ID)
		}
	}
	return ids, nil
}

// Source of a setting's value.
const (
	SettingDefault = "default"
	SettingSet     = "set"
)

// Settings lists every setting of org with its source, default, value and
// who set it, in group order, and the yaml keys the server ignores. It is
// member-only (requireMember). On the public listener it lists the
// organisation's own settings alone (hiddenOnPublic) and no ignored keys
// (sheerglassd.yaml is the box's).
func (s *Service) Settings(ctx context.Context, a Actor) (SettingsResponse, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "Settings"); err != nil {
		return SettingsResponse{}, err
	}
	org := a.Org
	var es []settings.Entry
	for _, g := range settings.Groups() {
		for _, k := range settings.GroupKeys(g) {
			e, _ := settings.Lookup(k)
			if hiddenOnPublic(ctx, e) {
				continue
			}
			es = append(es, e)
		}
	}
	views, err := s.settingViews(ctx, org, a.Operator, es)
	if err != nil {
		return SettingsResponse{}, err
	}
	ignored := s.IgnoredKeys()
	if IsPublic(ctx) {
		ignored = nil
	}
	return SettingsResponse{Settings: views, Ignored: ignored}, nil
}

// Setting returns one setting of a's org (KindNotFound for an unknown
// key, and on the public listener for a server setting). It is
// member-only, as Settings is.
func (s *Service) Setting(ctx context.Context, a Actor, key string) (SettingView, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "Setting"); err != nil {
		return SettingView{}, err
	}
	org := a.Org
	e, ok := settings.Lookup(key)
	if !ok || hiddenOnPublic(ctx, e) {
		return SettingView{}, serviceErr(KindNotFound, "no setting %q", key)
	}
	views, err := s.settingViews(ctx, org, a.Operator, []settings.Entry{e})
	if err != nil {
		return SettingView{}, err
	}
	return views[0], nil
}

// MaskSettingValue returns the value v of setting key as a page may show it:
// backup repository passwords masked (settings.Mask).
func MaskSettingValue(key string, v json.RawMessage) json.RawMessage { return settings.Mask(key, v) }

// settingViews builds the views of es. A server-scoped setting (Ingress,
// Telemetry) lives in the default org, so any org's view of it shows the
// default org's row and warning. A secret's Set, UpdatedBy and UpdatedAt
// come from the vault's masked listing; its value is never read. Unless
// operator, a setting whose value is an operator's (OperatorValue) shows
// whether it is set, with its value null (Masked).
func (s *Service) settingViews(ctx context.Context, org string, operator bool, es []settings.Entry) ([]SettingView, error) {
	if s.ss == nil {
		return nil, errors.New("settings: this server stores no settings")
	}
	type orgData struct {
		rows   map[string]settings.Row
		masked map[string]secrets.Masked
	}
	loaded := map[string]*orgData{}
	load := func(o string) (*orgData, error) {
		if d := loaded[o]; d != nil {
			return d, nil
		}
		_, rows, err := s.ss.Repairing(ctx, s.systemScope(o))
		if err != nil {
			return nil, err
		}
		ms, err := s.vault.List(ctx, s.systemScope(o), settings.PlatformApp)
		if err != nil {
			return nil, fmt.Errorf("settings: list secret settings of org %q: %w", o, err)
		}
		d := &orgData{rows: rows, masked: map[string]secrets.Masked{}}
		for _, m := range ms {
			d.masked[m.Name] = m
		}
		loaded[o] = d
		return d, nil
	}
	out := make([]SettingView, 0, len(es))
	for _, e := range es {
		owner := org
		if e.Scope == settings.ScopeServer {
			owner = s.settings.DefaultOrg()
		}
		d, err := load(owner)
		if err != nil {
			return nil, err
		}
		def, err := json.Marshal(e.Default)
		if err != nil {
			return nil, fmt.Errorf("settings: default of %s: %w", e.Key, err)
		}
		v := SettingView{
			Key: e.Key, Title: e.Title, Group: string(e.Group), Scope: string(e.Scope), Type: e.Type,
			Apply: string(e.Apply), Explain: e.Explain, Example: e.Example,
			Required: e.Required, Secret: e.Secret, ReadOnly: e.ReadOnly,
			Default: def, Value: def, Source: SettingDefault,
			Warning: s.applyFailure(owner, e.Group),
		}
		if e.Secret {
			v.Default, v.Value = json.RawMessage("null"), json.RawMessage("null")
			if m, ok := d.masked[e.VaultName]; ok {
				v.Set, v.Source, v.UpdatedBy, v.UpdatedAt = true, SettingSet, m.SetBy, m.SetAt
			}
		} else if r, ok := d.rows[e.Key]; ok {
			// A backup repository URL's password is shown masked; a save
			// that sends it back masked keeps the stored one.
			v.Value, v.Set, v.Source, v.UpdatedBy, v.UpdatedAt = settings.Mask(e.Key, r.Value), true, SettingSet, r.UpdatedBy, r.UpdatedAt
			if r.Err != nil {
				v.Value, v.Warning = def, "the stored value can't be read: save this setting again (the default is shown)"
			}
		}
		if e.OperatorValue && !operator {
			v.Value, v.Masked = json.RawMessage("null"), true
		}
		out = append(out, v)
	}
	return out, nil
}

// ZoneView is a Cloudflare zone as the zone picker shows it.
type ZoneView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"` // Cloudflare's: active, pending, ...
	// Managed: the zone is in cloudflare.zones.
	Managed bool `json:"managed"`
	// Unlisted: a managed zone the token does not see (deleted, or the
	// token lost access to it).
	Unlisted bool `json:"unlisted,omitempty"`
}

// TokenCheck is what the Cloudflare API token lacks. It never carries the
// token.
type TokenCheck struct {
	Active  bool     `json:"active"`
	Missing []string `json:"missing,omitempty"` // permissions, such as Zone:Read
}

// ZonesView is the registrar's zones, by name, and the token check.
type ZonesView struct {
	Zones []ZoneView `json:"zones"`
	Token TokenCheck `json:"token"`
}

// zoneReadHelp says how to give the token Zone:Read.
const zoneReadHelp = "the Cloudflare API token lacks Zone:Read, so it cannot list your zones: " +
	"edit the token in the Cloudflare dashboard (My Profile, API Tokens) and add the permission Zone, Zone, Read " +
	"for the account's zones, then reload"

// Zones lists the zones org's Cloudflare API token can see, each marked
// Managed when it is in cloudflare.zones, and the token check. Managed
// zones the token does not see are listed too (Unlisted). It works with
// Cloudflare off: turning Cloudflare on needs a zone picked first. A token
// that is unset, inactive or lacks Zone:Read is KindInvalid naming what to
// fix; Cloudflare failing is KindUnavailable. Neither the view nor an
// error carries the token.
func (s *Service) Zones(ctx context.Context, org string) (ZonesView, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return ZonesView{}, err
	}
	cf, err := s.registrar(org, snap)
	if err != nil {
		return ZonesView{}, err
	}
	check, err := cf.VerifyToken(ctx)
	if err != nil {
		return ZonesView{}, serviceErr(KindUnavailable, "could not verify the Cloudflare API token: %v", err)
	}
	switch {
	case !check.Active:
		return ZonesView{}, serviceErr(KindInvalid,
			"the Cloudflare API token is not active (expired, revoked or not yet valid): replace cloudflare.api_token")
	case slices.Contains(check.Missing, "Zone:Read"):
		return ZonesView{}, serviceErr(KindInvalid, "%s", zoneReadHelp)
	}
	zs, err := cf.ListZones(ctx)
	if err != nil {
		return ZonesView{}, serviceErr(KindUnavailable, "could not list the Cloudflare zones: %v", err)
	}
	managed := map[string]bool{}
	for _, z := range snap.Cloudflare.Zones {
		managed[z.ID] = true
	}
	v := ZonesView{Zones: []ZoneView{}, Token: TokenCheck{Active: check.Active, Missing: check.Missing}}
	seen := map[string]bool{}
	for _, z := range zs {
		seen[z.ID] = true
		v.Zones = append(v.Zones, ZoneView{ID: z.ID, Name: z.Name, Status: z.Status, Managed: managed[z.ID]})
	}
	for _, z := range snap.Cloudflare.Zones {
		if !seen[z.ID] {
			v.Zones = append(v.Zones, ZoneView{ID: z.ID, Name: z.Name, Managed: true, Unlisted: true})
		}
	}
	slices.SortFunc(v.Zones, func(a, b ZoneView) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	return v, nil
}

// registrar returns a Cloudflare client for org's token whether or not
// Cloudflare is on (Options.Cloudflare, when set, stands for it).
func (s *Service) registrar(org string, snap *settings.Snapshot) (ingress.Cloudflare, error) {
	if !snap.Cloudflare.TokenSet {
		return nil, serviceErr(KindInvalid, "cloudflare.api_token is not set: set the Cloudflare API token first, then pick zones")
	}
	if cf := s.cloudflare(org, snap); cf != nil {
		return cf, nil
	}
	if s.cfOverride != nil {
		// The test client stands in for every organisation's token.
		return s.cfOverride, nil
	}
	if s.newCF == nil {
		return nil, errors.New("cloudflare: this server has no Cloudflare client")
	}
	return s.newCF(snap.Cloudflare, org), nil
}

// applyFailure is the latest failed apply of org's group g, "" if none.
func (s *Service) applyFailure(org string, g settings.Group) string {
	f := &s.applyFailed
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[org][g]
}

// ConfirmRecoveryKey records that the owner stored the recovery key off the
// box: backup.recovery_key_confirmed becomes true, in one transaction with
// its own audit entry (recovery_key.confirm; the source comes from a), and
// the org's snapshot is swapped under the save lock. It is the only way to
// set that read-only key. It reads and prints no key material, runs no
// apply and so leaves the Backups group's failed-apply warning as it is.
// Confirming again succeeds and writes nothing, no second audit entry.
func (s *Service) ConfirmRecoveryKey(ctx context.Context, a Actor) error {
	ctx = a.with(ctx)
	if s.ss == nil {
		return errors.New("settings: this server stores no settings")
	}
	sc, err := s.scope(ctx, a, authz.OrgWrite)
	if err != nil {
		return err
	}
	_, _, err = s.ss.SaveReadOnly(ctx, a.Name, sc, recoveryKeySetting, json.RawMessage("true"),
		settings.ActionRecoveryKeyConfirm, s.settings)
	return settingsError(err)
}

// handleConfirmRecoveryKey answers POST /v1/recovery-key/confirm
// (Service.ConfirmRecoveryKey).
func (s *Server) handleConfirmRecoveryKey(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.ConfirmRecoveryKey(r.Context(), p.as(r.Context())); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// auditOperatorValues writes to the platform log, which only operators
// read, the old and new values of the operator's values (OperatorValue)
// among changes, a's save of group g: the organisation's settings.change
// entry names those keys alone, for its members read it.
func (s *Service) auditOperatorValues(ctx context.Context, a Actor, g settings.Group, changes []settings.Change) error {
	var logged []map[string]any
	for _, c := range changes {
		if e, ok := settings.Lookup(c.Key); !ok || !e.OperatorValue || c.Secret {
			continue
		}
		old, new := json.RawMessage("null"), json.RawMessage("null")
		if c.Old != nil {
			old = c.Old
		}
		if c.New != nil {
			new = c.New
		}
		logged = append(logged, map[string]any{"key": c.Key, "old": old, "new": new})
	}
	if len(logged) == 0 {
		return nil
	}
	_, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: settings.ActionChange, Target: string(g),
		Data: map[string]any{"org": a.Org, "group": string(g), "changes": logged}})
	return err
}

// appendNew appends each of vs that ws does not hold yet.
func appendNew(ws []string, vs ...string) []string {
	for _, v := range vs {
		if !slices.Contains(ws, v) {
			ws = append(ws, v)
		}
	}
	return ws
}
