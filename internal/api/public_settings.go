package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// The public entry's settings (public.mode, public.hostname, public.nodes).
// Saving them is a server-scoped save by the default org (SaveSettings), and
// turning the entry on is refused, before anything is stored, unless:
//   - the server has a public_listen on the edge network's gateway (the
//     listener the ingress proxies forward to);
//   - the ingress node is registered;
//   - every owner, admin and operator account has confirmed two-factor
//     sign-in (PublicHostnameReady): the sign-in page is then on the
//     internet;
//   - the hostname is not a domain an app exposes.
// The settings' own cross-key rules (settings.Snapshot.Check) already hold:
// a hostname and the ingress node, and for tunnel mode Cloudflare on and the
// hostname in a managed zone.
//
// Applying a save recomposes the ingress node (the route and the pinned
// address of sg-caddy follow the mode) and, in tunnel mode, publishes the
// hostname exactly as an app's domain is published: the tunnel's ingress,
// and the CNAME SheerGlass tags. A record it does not manage is never
// touched (a warning), and turning the mode off removes the route and
// deletes only the tagged record.
//
// Direct mode (its own container, sg-caddypublic, with its own ACME
// certificate on the box's ports 80 and 443) is applied by the same path
// but publishes nothing at Cloudflare and writes no DNS record (it cannot
// know the box's public address): the owner points the name at the box.
// Leaving tunnel mode for direct removes the tunnel route and the tagged
// record exactly as turning the entry off does; leaving direct removes the
// container, its ports and its volume's assignment (the certificates stay
// on disk).

// checkPublicSave refuses a save of the public group that would turn the
// entry on (or move its hostname) when it could not work or would not be
// safe. proposed is the snapshot the save would make. It is KindInvalid for
// a refusal and an internal error when a check could not be made.
func (s *Service) checkPublicSave(ctx context.Context, org string, keys []string, proposed *settings.Snapshot) error {
	if slices.Contains(keys, "public.nodes") && proposed.Public.Nodes {
		return serviceErr(KindInvalid, "public.nodes: node routes on the public hostname are not available yet; they wait for bring-your-own-node, so nodes reach the control plane on the private listener only")
	}
	if proposed.Public.Mode == settings.PublicOff {
		return nil
	}
	if !slices.Contains(keys, "public.mode") && !slices.Contains(keys, "public.hostname") {
		return nil // public.nodes alone
	}
	if s.publicListen == "" {
		return serviceErr(KindInvalid, "public.mode: public_listen is not set in sheerglassd.yaml, so there is no public listener to route to; "+
			"set it to the edge network's gateway address and a port (%s on a new box; `%s` prints the gateway of an sg-edge network created before 0.11.1) and run `sheerglassd install-units`",
			suggestedPublicListen(proposed.Ingress.EdgeSubnet), edgeGatewayCommand)
	}
	if err := CheckPublicListen(s.publicListen, proposed.Ingress.EdgeSubnet); err != nil {
		return serviceErr(KindInvalid, "public.mode: %v", err)
	}
	if kind, msg, err := s.publicGatewayProblem(ctx, org, proposed); err != nil {
		return err
	} else if kind == WarnPublicListenNotGateway {
		return serviceErr(KindInvalid, "public.mode: %s", msg)
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return err
	}
	if ingressNodeID(proposed, nodes) == "" {
		return serviceErr(KindInvalid, "public.mode: the ingress node %q is not a registered node", proposed.Ingress.Node)
	}
	if ok, missing := s.PublicHostnameReady(ctx); !ok {
		if len(missing) == 0 {
			return serviceErr(KindUnavailable, "public.mode: could not check whether every account has two-factor sign-in (see the server log), so the public entry was not turned on")
		}
		return serviceErr(KindInvalid, "public.mode: two-factor sign-in is not confirmed for %s; every owner, admin and operator must set it up before the sign-in page is on the internet",
			strings.Join(missing, ", "))
	}
	used, err := s.hostAppsStrict(ctx, org)
	if err != nil {
		return serviceErr(KindUnavailable, "public.hostname: cannot tell whether %s is an app's domain (%v); fix the app's spec or overrides first", proposed.Public.Hostname, err)
	}
	if app, ok := used[hostname.Canonical(proposed.Public.Hostname)]; ok {
		return serviceErr(KindInvalid, "public.hostname: %s is already exposed by app %s; choose another host name", proposed.Public.Hostname, app)
	}
	return nil
}

// suggestedPublicListen is the gateway address a new sg-edge network has
// (its first host address) and the default port for subnet, for the
// refusal's hint.
func suggestedPublicListen(edgeSubnet string) string {
	cfd, _, err := ingress.EdgeAddresses(edgeSubnet)
	if err != nil {
		return "the first host address of ingress.edge_subnet"
	}
	gw := cfd.Prev()
	return gw.String() + ":7701"
}

// ingressNodeWarning is on every save with the public entry on until the
// control plane can tell which node it runs on.
const ingressNodeWarning = "The ingress node must be the box sheerglassd runs on: the public listener is on this box's edge network, and SheerGlass cannot check that the ingress node is this box."

// applyPublic applies a save of the public group: the ingress node is
// recomposed under cur, and the hostname is published or withdrawn at
// Cloudflare. A dry run composes and reports without calling Cloudflare.
func (s *Service) applyPublic(ctx context.Context, org string, old, cur *settings.Snapshot, dryRun bool) (applied, error) {
	want, had := s.publicEntry(org, cur), s.publicEntry(org, old)
	// In tunnel mode every save publishes (idempotently), so a publish that
	// failed once is retried by saving the same values again.
	moved := want != nil || had != nil
	var cf ingress.Cloudflare
	var tun *tunnel
	if moved && !dryRun {
		if cf = s.cloudflare(org, cur); cf != nil {
			// The tunnel and its token exist before the recompose, so
			// cloudflared is in the assignment it stores.
			var err error
			if tun, _, err = s.prepareTunnel(ctx, org, cur, cf, true); err != nil {
				return applied{}, err
			}
		}
	}
	out, err := s.applyRecompose(ctx, org, "public.*", old, cur, []string{old.Ingress.Node, cur.Ingress.Node}, dryRun)
	if err != nil {
		return out, err
	}
	if !dryRun {
		s.watchPublic()
	}
	if cur.Public.Mode != settings.PublicOff {
		out.warnings = append(out.warnings, ingressNodeWarning)
	}
	switch {
	case cur.Public.Mode == settings.PublicDirect:
		out.effects = append(out.effects, fmt.Sprintf("Runs %s on this box's ports 80 and 443; it gets its own certificate for %s.", ingress.CaddyPublicName, cur.Public.Hostname))
		if s.directServesApps(cur) && !s.directServesApps(old) {
			out.effects = append(out.effects, effectDirectApps)
		}
		out.warnings = append(out.warnings, fmt.Sprintf("Direct mode: point an A record for %s at this box's public address yourself, "+
			"SheerGlass does not write it (the container publishes IPv4 ports only); ports 80 and 443 must be reachable from the internet%s.", cur.Public.Hostname, challengeNote(cur.Public.DNS01)))
	case old.Public.Mode == settings.PublicDirect:
		out.effects = append(out.effects, fmt.Sprintf("Removes %s and closes its ports 80 and 443; its certificates stay on disk.", ingress.CaddyPublicName))
		if s.directServesApps(old) {
			out.effects = append(out.effects, effectDirectAppsGone)
		}
	}
	if !moved {
		return out, nil
	}
	switch {
	case dryRun && want != nil:
		out.effects = append(out.effects, fmt.Sprintf("Routes %s through the tunnel and points its DNS record at it.", want.Hostname))
	case dryRun:
		out.effects = append(out.effects, fmt.Sprintf("Removes the tunnel route of %s and deletes its DNS record if SheerGlass created it.", had.Hostname))
	case cf == nil:
		out.warnings = append(out.warnings, "Cloudflare is off: the tunnel's routes and the DNS record of the public hostname were not changed "+
			"(set cloudflare.enabled, cloudflare.account_id, cloudflare.zones and cloudflare.api_token)")
	case tun == nil || tun.id == "":
		if tun != nil {
			out.warnings = append(out.warnings, tun.warnings...)
		}
		out.warnings = append(out.warnings, "the tunnel could not be ensured, so the public hostname's route and DNS record were not changed")
	default:
		out.warnings = append(out.warnings, s.publishPublic(ctx, cf, org, old, cur, want, had, tun)...)
	}
	return out, nil
}

// challengeNote is the end of the direct-mode reminder: what port the
// certificate challenge needs.
func challengeNote(dns01 bool) string {
	if dns01 {
		return " (the certificate is proved through Cloudflare DNS, so only port 443 is needed for it)"
	}
	return " (the certificate is proved over port 80)"
}

// publishPublic sets the tunnel's hosts and the hostname's DNS record for
// the move from had to want (either may be nil), and removes the tagged
// record of a hostname no longer published. It returns warnings; what goes
// wrong is audited by publish and removePublicRecord.
func (s *Service) publishPublic(ctx context.Context, cf ingress.Cloudflare, org string, old, cur *settings.Snapshot, want, had *ingress.PublicEntry, tun *tunnel) []string {
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return []string{"the public hostname's tunnel route was not changed: internal error (see the server log)"}
	}
	ingID := ingressNodeID(cur, nodes)
	if ingID == "" {
		return []string{fmt.Sprintf("the ingress node %q is not registered, so the public hostname's tunnel route was not changed", cur.Ingress.Node)}
	}
	var domains []string
	tun.publicHost = ""
	if want != nil {
		domains = []string{want.Hostname}
		tun.publicHost = want.Hostname
	}
	ws := slices.Clone(tun.warnings)
	ws = append(ws, s.publish(ingress.WithAudit(ctx, map[string]any{"setting": "public.mode"}), cf, org, cur.Cloudflare.Zones, ingID, tun, domains)...)
	if had != nil && (want == nil || want.Hostname != had.Hostname) {
		ws = append(ws, s.removePublicRecord(ctx, cf, org, old.Cloudflare.Zones, had.Hostname)...)
	}
	return ws
}

// removePublicRecord deletes the DNS record(s) SheerGlass tagged for host,
// the public hostname that is no longer published. A record without the
// tag is never touched, and neither is a host an app now uses, nor one
// that is the public hostname again by the time it runs. It holds
// tunnelMu, as a deploy's write of the public record does (routeTunnel),
// so the two happen in order.
func (s *Service) removePublicRecord(ctx context.Context, cf ingress.Cloudflare, org string, zones []config.ZoneConf, host string) []string {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	z, ok := zoneFor(zones, host)
	if !ok {
		return []string{fmt.Sprintf("dns %s: no managed zone holds this host; its record was left unchanged", host)}
	}
	if now, err := s.snapshot(ctx, org); err != nil {
		log.Printf("sheerglassd: api: public hostname record %s: %v", host, err)
		return []string{fmt.Sprintf("dns %s: cannot tell whether it is the public hostname again, so its record was left unchanged", host)}
	} else if pe := s.publicEntry(org, now); pe != nil && hostname.Canonical(pe.Hostname) == hostname.Canonical(host) {
		return nil // published again since: its record stays
	}
	note := func(rec, outcome, msg string) {
		data := map[string]any{"host": host, "zone": z.ID, "record": rec, "outcome": outcome, "setting": "public.mode"}
		if msg != "" {
			data["error"] = msg
		}
		if err := s.auditSystem(ctx, org, "dns.delete", host, data); err != nil {
			log.Printf("sheerglassd: api: audit dns.delete %s: %v", host, err)
		}
	}
	used, err := s.hostAppsStrict(ctx, org)
	if err != nil {
		note("", "refused", "cannot tell whether the host is in use: "+err.Error())
		return []string{fmt.Sprintf("dns %s: cannot tell whether an app uses it, so its record was left unchanged", host)}
	}
	if app, ok := used[hostname.Canonical(host)]; ok {
		note("", "refused", "in use by app "+app)
		return nil
	}
	recs, err := hostRecords(ctx, cf, z, host)
	if err != nil {
		note("", "failed", err.Error())
		return []string{fmt.Sprintf("dns %s: its record could not be looked up, so it was left in place: %v", host, err)}
	}
	var ws []string
	for _, r := range recs {
		if !r.Managed {
			continue
		}
		err := cf.DeleteRecord(ingress.WithoutAudit(ctx), z.ID, r.ID)
		switch {
		case err == nil:
			note(r.ID, "done", "")
		case errors.Is(err, ingress.ErrNotOurs):
			note(r.ID, "refused", "not managed by SheerGlass")
		default:
			note(r.ID, "failed", err.Error())
			ws = append(ws, fmt.Sprintf("dns %s: its record could not be deleted: %v", host, err))
		}
	}
	return ws
}

// GroupTitle is the display name of the settings group with id ("public" is
// "Public entry"), "" for an unknown id.
func GroupTitle(id string) string { return settings.Group(id).Title() }

// IsSystemSetting reports whether key is a system setting in org, whose
// default organisation is defaultOrg (settings.Entry.IsSystem): saving it
// needs an operator. False for an unknown key.
func IsSystemSetting(key, org, defaultOrg string) bool {
	e, ok := settings.Lookup(key)
	return ok && e.IsSystem(org, defaultOrg)
}
