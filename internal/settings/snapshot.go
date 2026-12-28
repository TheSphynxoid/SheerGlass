package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// Cloudflare is the Cloudflare group as the rest of the code reads it. The
// token itself stays in the vault; TokenSet says whether it is there.
type Cloudflare struct {
	Enabled   bool
	AccountID string
	// Zones are the zones SheerGlass may write DNS in (cloudflare.zones).
	Zones    []config.ZoneConf
	TokenSet bool
}

// ZoneNames returns the names of the managed zones, in their order.
func (c Cloudflare) ZoneNames() []string {
	names := make([]string, 0, len(c.Zones))
	for _, z := range c.Zones {
		names = append(names, z.Name)
	}
	return names
}

// The values of public.mode.
const (
	PublicOff    = "off"
	PublicTunnel = "tunnel"
	PublicDirect = "direct"
)

// Public is the public entry's settings (the public.* keys): the mode (off,
// tunnel or direct), the hostname people use, and whether node routes are
// reachable through it. DNS01 (direct mode) has the box's own Caddy prove
// the hostname through Cloudflare DNS instead of the HTTP challenge.
type Public struct {
	Mode, Hostname string
	Nodes          bool
	DNS01          bool
	// DNS01TokenSet says the DNS-01 token (public.dns01_token, in the
	// vault) exists.
	DNS01TokenSet bool
}

// TailnetAuthKeyVault is the platform vault name of tailnet.auth_key.
const TailnetAuthKeyVault = "TAILNET_AUTH_KEY"

// The tailnet defaults: the image Task 0's spike ran (stable 1.104.7),
// pinned by its digest, and the pair network's /29 beside sg-edge's
// default range.
const (
	DefaultTailnetImage  = "tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4"
	DefaultTailnetSubnet = "10.254.253.0/29"
	// DefaultTailnetControlHost is where the key goes with no
	// tailnet.control_url: Tailscale's control server.
	DefaultTailnetControlHost = "controlplane.tailscale.com"
)

// Tailnet is the box's tailnet node (the tailnet.* keys): the server its
// key was made for (ControlURL, "" for Tailscale's), the image, the name it
// takes ("" for sheerglass-<ingress node>) and its pair network's range.
// The key stays in the vault (TailnetAuthKeyVault); AuthKeySet says
// whether it is there.
type Tailnet struct {
	AuthKeySet                          bool
	ControlURL, Image, Hostname, Subnet string
}

// The values of smtp.tls.
const (
	SMTPStartTLS = "starttls"
	SMTPTLS      = "tls"
	SMTPNone     = "none"
)

// DefaultSMTPPort is smtp.port unset: the submission port.
const DefaultSMTPPort = 587

// SMTPPasswordVault is the platform vault name of smtp.password.
const SMTPPasswordVault = "SMTP_PASSWORD"

// SMTP is an organisation's mail server for notifications (the smtp.*
// keys). In the default organisation it is the box's, which every
// organisation without a Host of its own uses. The password stays in the
// vault (SMTPPasswordVault); PasswordSet says whether it is there.
type SMTP struct {
	Host        string
	Port        int
	Username    string
	From        string
	TLS         string
	PasswordSet bool
}

// Snapshot is one org's settings, built by Build and never modified after:
// share it, don't change it. Required settings that are unset are "".
type Snapshot struct {
	Domain, Registry string
	// RegistryUser and RegistryTokenSet are the nodes' pull login; the
	// token itself stays in the vault (RegistryPullTokenVault).
	RegistryUser     string
	RegistryTokenSet bool
	Cloudflare       Cloudflare
	Ingress          config.IngressConf
	Public           Public
	Tailnet          Tailnet
	Sizes            map[string]config.Size
	Backup           config.BackupConf
	// Telemetry.Node is "" while telemetry is off (the rest of the code
	// reads an empty node as off); when on, it is telemetry.node or, if
	// that is empty, ingress.node.
	Telemetry            config.TelemetryConf
	TelemetryEnabled     bool
	RecoveryKeyConfirmed bool
	// AutoPatchUpdates: install newer patch releases automatically.
	AutoPatchUpdates bool
	// ListenPlainHTTP: the private listener also answers plain HTTP.
	ListenPlainHTTP    bool
	ChecklistDismissed []string
	// AgentMaxGrantDays is the longest grant a person may give an agent
	// in the org, in days (agents.max_grant_days).
	AgentMaxGrantDays int
	// AgentExtraRisky are the API actions the org holds for approval when
	// an agent calls them, beyond the built-in ones (agents.extra_risky).
	AgentExtraRisky []string
	// SMTP is the org's mail server (smtp.*); Host "" means the box's.
	SMTP SMTP
	// NotifyAllowedPrivateHosts are the hosts notifications may reach
	// though they are private (notify.allowed_private_hosts, server).
	NotifyAllowedPrivateHosts []string
	// Cleanup is the nodes' image cleanup (cleanup.*, server).
	Cleanup Cleanup
	// Unread are the keys whose stored value can't be opened, at their
	// default here (Store.Repairing). A snapshot in use has none.
	Unread []string
	// Loose are the keys whose stored value is written in a form a save
	// now refuses (a key in another case, or given twice: saved before
	// v0.20.0). Each is read as that release read it, once, and every
	// reader of it reads that one value (Row.Loose); saving it again
	// stores it as a save writes it.
	Loose []string
}

// Cleanup is when and how much each node's agent cleans up: Time is HH:MM
// in the node's own time, Threshold the Docker disk use in percent above
// which a timed run removes images, Keep the deployments whose images each
// service keeps.
type Cleanup struct {
	Time      string
	Threshold int
	Keep      int
}

// Build makes a snapshot from stored values (setting key to JSON). An
// absent key, or a JSON null, takes its default. secretsSet says, by
// setting key, which secret settings have a value in the vault; a secret
// key present in values (a save in progress) is validated and counts as
// set, and its value is not kept. Each value is validated on its own, and
// then the cross-key rules run (Check). Errors name the key.
func Build(values map[string]json.RawMessage, secretsSet map[string]bool) (*Snapshot, error) {
	return build(values, secretsSet, nil)
}

// build is Build, with the keys in stored read as stored values are
// (Entry.lax): a value saved before, not one a save brings.
func build(values map[string]json.RawMessage, secretsSet map[string]bool, stored []string) (*Snapshot, error) {
	var errs []error
	for _, k := range sortedKeys(values) {
		if _, ok := index[k]; !ok {
			errs = append(errs, fmt.Errorf("%s: unknown setting", k))
		}
	}
	s := &Snapshot{}
	for _, e := range registry {
		r, ok := values[e.Key]
		if ok && isNull(r) {
			ok = false
		}
		if e.Secret {
			if ok {
				if err := e.Validate(r); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", e.Key, err))
					continue
				}
			}
			if ok || secretsSet[e.Key] {
				e.set(s, "")
			}
			continue
		}
		if !ok {
			if e.Required {
				continue // unset: deploys refuse until it is set
			}
			r = e.defaultJSON()
		}
		parse := e.parse
		if e.lax != nil && slices.Contains(stored, e.Key) {
			parse = e.lax
		}
		v, err := parse(r)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Key, err))
			continue
		}
		e.set(s, v)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	switch {
	case !s.TelemetryEnabled:
		s.Telemetry.Node = ""
	case s.Telemetry.Node == "":
		s.Telemetry.Node = s.Ingress.Node
	}
	if err := s.Check(); err != nil {
		return nil, err
	}
	return s, nil
}

// Check applies the rules between keys. A switch that is off
// (cloudflare.enabled, telemetry.enabled) allows its group incomplete.
func (s *Snapshot) Check() error {
	var errs []error
	if s.Cloudflare.Enabled {
		var missing []string
		if s.Cloudflare.AccountID == "" {
			missing = append(missing, "cloudflare.account_id")
		}
		if len(s.Cloudflare.Zones) == 0 {
			missing = append(missing, "cloudflare.zones")
		}
		if !s.Cloudflare.TokenSet {
			missing = append(missing, "cloudflare.api_token")
		}
		if len(missing) > 0 {
			errs = append(errs, fmt.Errorf("cloudflare.enabled: Cloudflare is on but %s %s not set",
				strings.Join(missing, ", "), isAre(len(missing))))
		}
		if d := s.Domain; d != "" && len(s.Cloudflare.Zones) > 0 &&
			!slices.ContainsFunc(s.Cloudflare.Zones, func(z config.ZoneConf) bool { return z.Name == d }) {
			errs = append(errs, fmt.Errorf("domain: %q is not one of cloudflare.zones (%s); with Cloudflare on, the default domain must be a managed zone",
				d, strings.Join(s.Cloudflare.ZoneNames(), ", ")))
		}
	}
	if s.Public.Mode != PublicOff {
		if s.Public.Hostname == "" {
			errs = append(errs, fmt.Errorf("public.mode: %s needs public.hostname", s.Public.Mode))
		}
		if s.Ingress.Node == "" {
			errs = append(errs, fmt.Errorf("public.mode: %s needs ingress.node (the public entry runs on the ingress node)", s.Public.Mode))
		}
	}
	if s.Public.Mode == PublicTunnel {
		if !s.Cloudflare.Enabled {
			errs = append(errs, errors.New("public.mode: tunnel needs Cloudflare on (cloudflare.enabled); use direct, or turn Cloudflare on first"))
		} else if h := s.Public.Hostname; h != "" && !slices.ContainsFunc(s.Cloudflare.Zones, func(z config.ZoneConf) bool {
			return z.Name != "" && (h == z.Name || strings.HasSuffix(h, "."+z.Name))
		}) {
			errs = append(errs, fmt.Errorf("public.hostname: %q is in none of cloudflare.zones (%s); tunnel mode writes DNS only in a managed zone",
				h, strings.Join(s.Cloudflare.ZoneNames(), ", ")))
		}
	}
	if s.Public.DNS01 && s.Public.Mode != PublicOff {
		switch {
		case s.Public.Mode != PublicDirect:
			errs = append(errs, errors.New("public.dns01: only direct mode has certificates of its own; turn it off, or use public.mode direct"))
		case !s.Cloudflare.Enabled:
			errs = append(errs, errors.New("public.dns01: the DNS challenge goes through Cloudflare, so cloudflare.enabled must be on"))
		default:
			if h := s.Public.Hostname; h != "" && !slices.ContainsFunc(s.Cloudflare.Zones, func(z config.ZoneConf) bool {
				return z.Name != "" && (h == z.Name || strings.HasSuffix(h, "."+z.Name))
			}) {
				errs = append(errs, fmt.Errorf("public.dns01: %q is in none of cloudflare.zones (%s); the DNS challenge needs a managed zone",
					h, strings.Join(s.Cloudflare.ZoneNames(), ", ")))
			}
		}
		if s.Public.Mode == PublicDirect && !s.Public.DNS01TokenSet {
			errs = append(errs, errors.New("public.dns01: set public.dns01_token first (a Cloudflare token with Zone > DNS > Edit on the hostname's zone only); cloudflare.api_token is never used for the challenge"))
		}
		if s.Public.Mode == PublicDirect && stockCaddyImage(s.Ingress.CaddyImage) {
			errs = append(errs, fmt.Errorf("public.dns01: ingress.caddy_image %q is the stock Caddy image, which has no Cloudflare DNS module; "+
				"build one with it (xcaddy build --with github.com/caddy-dns/cloudflare) and set ingress.caddy_image to it", s.Ingress.CaddyImage))
		}
	}
	if s.TelemetryEnabled {
		if s.Telemetry.Node == "" {
			errs = append(errs, errors.New("telemetry.enabled: telemetry is on but there is no node (set telemetry.node or ingress.node)"))
		}
		var missing []string
		for _, k := range config.TelemetryImageKeys {
			if s.Telemetry.Images[k] == "" {
				missing = append(missing, "telemetry.images."+k)
			}
		}
		if len(missing) > 0 {
			errs = append(errs, fmt.Errorf("telemetry.enabled: telemetry is on but %s %s not set (images are pinned in settings, never in code)",
				strings.Join(missing, ", "), isAre(len(missing))))
		}
	}
	if s.Telemetry.VMPort == s.Telemetry.VLPort {
		errs = append(errs, fmt.Errorf("telemetry.vm_port and telemetry.vl_port are both %d; they must differ", s.Telemetry.VMPort))
	}
	if s.SMTP.Host != "" && s.SMTP.From == "" {
		errs = append(errs, errors.New("smtp.from: a mail server (smtp.host) needs a sender address"))
	}
	if t := s.Backup.SelfTarget; t != "" && !slices.ContainsFunc(s.Backup.Targets, func(c config.TargetConf) bool { return c.Name == t }) {
		errs = append(errs, fmt.Errorf("backup.self_target: %q is not one of backup.targets", t))
	}
	if t := s.Backup.OffboxDefault; t != "" {
		i := slices.IndexFunc(s.Backup.Targets, func(c config.TargetConf) bool { return c.Name == t })
		switch {
		case i < 0:
			errs = append(errs, fmt.Errorf("backup.offbox_default: %q is not one of backup.targets", t))
		case !s.Backup.Targets[i].Offbox:
			errs = append(errs, fmt.Errorf("backup.offbox_default: %q is not an off-box target (mark it offbox in backup.targets)", t))
		}
	}
	return errors.Join(errs...)
}

func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// stockCaddyImage reports whether image is the official Caddy image
// (caddy, library/caddy, docker.io/library/caddy; any tag or digest), which
// ships without DNS provider modules.
func stockCaddyImage(image string) bool {
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndexByte(image, ':'); i >= 0 && !strings.Contains(image[i:], "/") {
		image = image[:i]
	}
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		image = strings.TrimPrefix(image, p)
	}
	return image == "caddy" || image == "library/caddy"
}

// tailnetEdgeKeys are the settings whose save checks the tailnet pair's
// network against sg-edge's (saveCheck).
var tailnetEdgeKeys = []string{"tailnet.auth_key", "tailnet.subnet", "ingress.edge_subnet"}

// saveCheck applies the rules between keys that a save of values, making
// s, must keep, but a load never applies: a rule a release adds must not
// stop a box from loading what an earlier release stored. Once the tailnet
// is configured (its key set), its pair's network (tailnet.subnet) is
// apart from sg-edge's: a save of the key, of the subnet or of the edge
// subnet that would overlap them is refused. Before, the subnet claims
// nothing, so a stored edge subnet that covers the default one (any IPv4
// range of /29 or more is one) saves and loads as before.
func (s *Snapshot) saveCheck(values map[string]json.RawMessage) error {
	if !s.Tailnet.AuthKeySet || !slices.ContainsFunc(tailnetEdgeKeys, func(k string) bool { _, ok := values[k]; return ok }) {
		return nil
	}
	p, err := netip.ParsePrefix(s.Tailnet.Subnet)
	if err != nil {
		return nil
	}
	if edge, err := netip.ParsePrefix(s.Ingress.EdgeSubnet); err == nil && p.Overlaps(edge) {
		return fmt.Errorf("tailnet.subnet: %s overlaps ingress.edge_subnet %s; the tailnet pair's network needs a range of its own",
			s.Tailnet.Subnet, s.Ingress.EdgeSubnet)
	}
	return nil
}
