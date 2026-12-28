package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/jsonin"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/robfig/cron/v3"
)

// The per-key rules, the only copy: internal/config no longer validates
// platform settings. The messages name values, and Build adds the key in
// front.

var (
	// targetNameRe also names sizes, as config and spec do.
	targetNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	secretNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	// retentionRe matches retention periods both VictoriaMetrics and
	// VictoriaLogs accept, like "30d" or "4w".
	retentionRe = regexp.MustCompile(`^[1-9][0-9]*[hdwy]$`)
	// dnsLabelRe is one lowercase DNS label.
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// registryHostRe is a registry host with an optional port.
	registryHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
	// registryPathRe is one repository path component (OCI distribution).
	registryPathRe = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$`)
	// nodeNameRe is lenient: any hostname-like agent node_name.
	nodeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	// imageRe is an image reference without spaces.
	imageRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
	// cloudflareIDRe covers Cloudflare's 32-hex-digit account and zone ids.
	cloudflareIDRe = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	// zoneIDRe is a zone id as Cloudflare's API returns it.
	zoneIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// decodeAs turns v into a T: v may be a T, JSON (json.RawMessage or
// []byte) or any value that marshals to JSON of T's shape. Decoding is
// strict: unknown object fields and trailing data are errors. desc names
// the expected shape in the error ("a whole number").
func decodeAs[T any](v any, desc string) (T, error) {
	var zero T
	if t, ok := v.(T); ok {
		return t, nil
	}
	var b []byte
	switch x := v.(type) {
	case json.RawMessage:
		b = x
	case []byte:
		b = x
	default:
		var err error
		if b, err = json.Marshal(v); err != nil {
			return zero, fmt.Errorf("must be %s", desc)
		}
	}
	if isNull(b) {
		return zero, errors.New("needs a value (null resets a setting to its default)")
	}
	// One reading of the value, the one the store keeps too: a key given
	// twice, or a field's name in another case, is refused (jsonin).
	var t T
	if err := jsonin.Decode(b, &t); err != nil {
		var ute *json.UnmarshalTypeError
		var refused *jsonin.Error
		switch {
		case errors.As(err, &refused):
			return zero, fmt.Errorf("must be %s (%s)", desc, refused.Error())
		case errors.As(err, &ute) || errors.Is(err, io.EOF):
			return zero, fmt.Errorf("must be %s", desc)
		}
		return zero, fmt.Errorf("must be %s (%s)", desc, strings.TrimPrefix(err.Error(), "json: "))
	}
	return t, nil
}

// storedAs is a stored value b of a T as every reader reads it. A value a
// save takes (jsonin) is b itself. One that a save refuses, a key in
// another case than its field's or given twice, was stored before v0.20.0
// read such keys: it is decoded as that release did (encoding/json: a
// field's name in any case, the last of a repeated key) and written anew
// from the T, so that no reader can take another of its keys. loose says
// so. A value even that decode refuses is b, for Build to name.
func storedAs[T any](b json.RawMessage) (json.RawMessage, bool) {
	if isNull(b) || jsonin.Check(b, reflect.TypeFor[T]()) == nil {
		return b, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var t T
	if err := dec.Decode(&t); err != nil {
		return b, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return b, false
	}
	out, err := json.Marshal(t)
	if err != nil {
		return b, false
	}
	return out, true
}

func isNull(b []byte) bool {
	return bytes.Equal(bytes.TrimSpace(b), []byte("null"))
}

func validDomain(s string) error {
	if s == "" {
		return errors.New("is required")
	}
	if len(s) > 253 || !strings.Contains(s, ".") {
		return fmt.Errorf("%q must be a domain name such as example.com", s)
	}
	for _, l := range strings.Split(s, ".") {
		if !dnsLabelRe.MatchString(l) {
			return fmt.Errorf("%q must be a lowercase domain name such as example.com (no scheme, port or path)", s)
		}
	}
	return nil
}

func validRegistry(s string) error {
	if s == "" {
		return errors.New("is required")
	}
	const like = "like ghcr.io/example or registry.example.com:5000/team (lowercase, no scheme, tag or trailing slash)"
	host, path, ok := strings.Cut(s, "/")
	if !ok || path == "" || !registryHostRe.MatchString(host) {
		return fmt.Errorf("%q must be a registry host and namespace, %s", s, like)
	}
	// As Docker does: the first component is a host if it has a dot or a
	// port, or is localhost (so nas:5000/team is a LAN registry).
	h, port, hasPort := strings.Cut(host, ":")
	if !hasPort && !strings.Contains(h, ".") && h != "localhost" {
		return fmt.Errorf("%q must start with a registry host (a name with a dot or a port, or localhost), %s", s, like)
	}
	if hasPort {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("%q: registry port %s is out of range (1-65535)", s, port)
		}
	}
	for _, c := range strings.Split(path, "/") {
		if !registryPathRe.MatchString(c) {
			return fmt.Errorf("%q must be a registry host and namespace, %s", s, like)
		}
	}
	return nil
}

func validDismissed(ids []string) error {
	seen := map[string]bool{}
	for _, id := range ids {
		switch {
		case !slices.Contains(ChecklistIDs, id):
			return fmt.Errorf("%q is not a checklist item (items: %s)", id, strings.Join(ChecklistIDs, ", "))
		case !ChecklistDismissable(id):
			return fmt.Errorf("checklist item %q cannot be dismissed", id)
		case seen[id]:
			return fmt.Errorf("checklist item %q is listed twice", id)
		}
		seen[id] = true
	}
	return nil
}

func anyBool(bool) error { return nil }

func validCloudflareID(s string) error {
	if s != "" && !cloudflareIDRe.MatchString(s) {
		return fmt.Errorf("%q must be the id Cloudflare's dashboard shows (letters and digits)", s)
	}
	return nil
}

func validZones(zs []config.ZoneConf) error {
	seen := map[string]bool{}
	for _, z := range zs {
		switch {
		case z.ID == "":
			return fmt.Errorf("zone %q: id is required", z.Name)
		case !zoneIDRe.MatchString(z.ID):
			return fmt.Errorf("zone %q: id %q must be the zone's id, 32 lowercase hex digits", z.Name, z.ID)
		case z.Name == "":
			return fmt.Errorf("zone %s: name is required (the zone's domain, such as example.com)", z.ID)
		case seen[z.ID]:
			return fmt.Errorf("zone %s is listed twice", z.ID)
		}
		if err := validDomain(z.Name); err != nil {
			return fmt.Errorf("zone %s: name %w", z.ID, err)
		}
		seen[z.ID] = true
	}
	return nil
}

func validSecret(s string) error {
	if s == "" {
		return errors.New("must not be empty")
	}
	return nil
}

// RegistryPullTokenVault is the platform vault name of registry.pull_token.
const RegistryPullTokenVault = "REGISTRY_PULL_TOKEN"

func validRegistryUser(s string) error {
	if len(s) > 100 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == ':' || r == 0x7f }) {
		return fmt.Errorf("%q must be a registry user name (no spaces or colons, at most 100 characters)", s)
	}
	return nil
}

func validNode(s string) error {
	if s != "" && !nodeNameRe.MatchString(s) {
		return fmt.Errorf("%q must be a node name (the agent's node_name)", s)
	}
	return nil
}

func validEdgeSubnet(s string) error {
	// /29 or larger: cloudflared is pinned at .2, Docker allocates from the
	// upper half.
	if p, err := netip.ParsePrefix(s); err != nil || !p.Addr().Is4() || p.Bits() > 29 {
		return fmt.Errorf("%q must be an IPv4 subnet of /29 or larger, like %s", s, config.DefaultEdgeSubnet)
	}
	return nil
}

func validPort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%d is out of range (1-65535)", p)
	}
	return nil
}

// validVerifyPort is a port the verifier may listen on: below 1024 (only
// root binds one, so no other program can answer in its place), and never
// 80 or 443, which sg-caddypublic publishes on every address of the host.
func validVerifyPort(p int) error {
	if p < 1 || p > 1023 {
		return fmt.Errorf("%d is out of range (1-1023: the verifier listens on a port only root can open)", p)
	}
	if p == 80 || p == 443 {
		return fmt.Errorf("%d is the public entry's own port; choose another below 1024", p)
	}
	return nil
}

func validImage(s string) error {
	if !imageRe.MatchString(s) {
		return fmt.Errorf("%q must be an image reference, like caddy:2", s)
	}
	return nil
}

func validSchedule(s string) error {
	if s == "" {
		return errors.New("must be a cron schedule, like 0 3 * * *")
	}
	if _, err := spec.ParseBackupSchedule(s); err != nil {
		return fmt.Errorf("%q: %w", s, err)
	}
	return nil
}

// cronSyntax is what a release before v0.20.0 took as a backup schedule: a
// cron expression, whether or not it ever fires.
func cronSyntax(s string) (err error) {
	if s == "" {
		return errors.New("must be a cron schedule, like 0 3 * * *")
	}
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("%q is not a cron schedule", s)
		}
	}()
	if _, err := cron.ParseStandard(s); err != nil {
		return fmt.Errorf("%q: %w", s, err)
	}
	return nil
}

// validTargets is what a save of backup.targets takes.
func validTargets(ts []config.TargetConf) error { return checkTargets(ts, true) }

// MaxRepoBytes is the longest repo a save of backup.targets takes. A node's
// assignment carries an organisation's targets in each of its backup jobs,
// one a resource, and is sealed whole within a bound that the organisations
// granted the node share: the server counts each job's repo at this length
// at least (api's shareBoundary).
const MaxRepoBytes = 1024

// vaultKeys is the setting that keeps each vault name a secret setting owns
// (Entry.VaultName), made from the registry by init: checkTargets, which
// the registry names, cannot read the registry itself as it is made.
var vaultKeys = map[string]string{}

func init() {
	for _, e := range registry {
		if e.VaultName != "" {
			vaultKeys[e.VaultName] = e.Key
		}
	}
}

// validStoredTargets is what a stored backup.targets is read as (keptIfStored):
// as v0.19.1 took it, without the check of a repo URL's password, which reads
// a port and an @ in the path (rest:http://host:8000/a@b/c) as a password
// holding a /.
func validStoredTargets(ts []config.TargetConf) error { return checkTargets(ts, false) }

func checkTargets(ts []config.TargetConf, strict bool) error {
	seen := map[string]bool{}
	for _, t := range ts {
		switch {
		case !targetNameRe.MatchString(t.Name):
			return fmt.Errorf("target name %q must match %s", t.Name, targetNameRe)
		case t.Name == config.LocalBackupTarget:
			return fmt.Errorf("target name %q is the implicit on-node target", t.Name)
		case seen[t.Name]:
			return fmt.Errorf("target %q is configured twice", t.Name)
		case t.Repo == "":
			return fmt.Errorf("target %q: repo is required", t.Name)
		case !repoURL(t.Repo) && !strings.HasPrefix(t.Repo, "/") && !filepath.IsLocal(filepath.FromSlash(t.Repo)):
			return fmt.Errorf("target %q: a relative repo path must stay under the data root", t.Name)
		case !secretNameRe.MatchString(t.PasswordSecret):
			return fmt.Errorf("target %q: password_secret %q must be a secret name matching %s", t.Name, t.PasswordSecret, secretNameRe)
		case t.PricePerGBMonth < 0:
			return fmt.Errorf("target %q: price_per_gb_month must not be negative", t.Name)
		case strict && len(t.Repo) > MaxRepoBytes:
			return fmt.Errorf("target %q: its repo is %d bytes; a repo is at most %d", t.Name, len(t.Repo), MaxRepoBytes)
		case strict && (vaultKeys[t.PasswordSecret] != "" || IsRepoPasswordName(t.PasswordSecret)):
			return fmt.Errorf("target %q: password_secret %s is a secret a setting keeps; name a _platform secret of the target's own", t.Name, t.PasswordSecret)
		case strict && unencodedPassword(t.Repo):
			return fmt.Errorf("target %q: the password in its repo URL holds /, ? or # as they are; percent-encode them (%%2F, %%3F, %%23)", t.Name)
		case strict && unclearRepoURL(t.Repo):
			return fmt.Errorf("target %q: its repo URL can't be read for one host: percent-encode @, :, /, ? and # in its user name and password, "+
				"and an @ after its host when it has a password (%%40)", t.Name)
		case t.RepoPasswordSecret != "":
			return fmt.Errorf("target %q: repo_password_secret is SheerGlass's own: give the password in the repo URL", t.Name)
		}
		seen[t.Name] = true
	}
	return nil
}

// unclearRepoURL reports whether repo's URL (after ://) is one that a save
// refuses for what it would show: a URL that doesn't parse (such as a user
// name with an @ and a password with a /), or one with a password and an @
// after its host, which could be read for another host than the one backups
// go to (MaskRepo).
func unclearRepoURL(repo string) bool {
	i := strings.Index(repo, "://")
	if i < 0 {
		return false
	}
	raw := repo
	if c := strings.LastIndex(repo[:i], ":"); c >= 0 {
		raw = repo[c+1:]
	}
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	if _, pw := u.User.Password(); !pw {
		return false
	}
	rest := repo[i+3:]
	cut := strings.IndexAny(rest, "/?#")
	return cut >= 0 && strings.Contains(rest[cut:], "@")
}

func validSelfTarget(s string) error {
	if s != "" && !targetNameRe.MatchString(s) {
		return fmt.Errorf("%q must be a target name matching %s", s, targetNameRe)
	}
	return nil
}

func validImages(m map[string]string) error {
	for _, k := range sortedKeys(m) {
		if !slices.Contains(config.TelemetryImageKeys, k) {
			return fmt.Errorf("%q is not a telemetry image (images: %s)", k, strings.Join(config.TelemetryImageKeys, ", "))
		}
		if err := validImage(m[k]); err != nil {
			return fmt.Errorf("%s: %w", k, err)
		}
	}
	return nil
}

func validRetention(s string) error {
	if !retentionRe.MatchString(s) {
		return fmt.Errorf("%q must be a period like 30d (h, d, w or y)", s)
	}
	return nil
}

func validSizes(m map[string]config.Size) error {
	if _, ok := m["small"]; !ok {
		return errors.New("must have a small size (managed Postgres uses it)")
	}
	for _, name := range sortedKeys(m) {
		sz := m[name]
		switch {
		case !targetNameRe.MatchString(name):
			return fmt.Errorf("size name %q must match %s", name, targetNameRe)
		case sz.CPUs <= 0:
			return fmt.Errorf("size %q: cpus must be more than 0", name)
		case sz.MemoryMB <= 0:
			return fmt.Errorf("size %q: memory_mb must be more than 0", name)
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

func validPublicMode(s string) error {
	switch s {
	case PublicOff, PublicTunnel, PublicDirect:
		return nil
	}
	return fmt.Errorf("%q must be %s, %s or %s", s, PublicOff, PublicTunnel, PublicDirect)
}

// validTailnetControlURL is "" (Tailscale's) or an https URL of a control
// server: a host name or address, a port maybe, a path maybe, and no user,
// query or fragment. A refusal never repeats the URL: it may hold a
// password.
//
// It reaches sg-tailnet as TS_EXTRA_ARGS, which containerboot splits on
// every Unicode space into flags of `tailscale up`: printable ASCII alone
// (printableASCII), so that it stays one flag.
func validTailnetControlURL(s string) error {
	if s == "" {
		return nil
	}
	const want = "must be an https:// URL of the control server, like https://headscale.example.net, with no user, query or fragment, in printable ASCII"
	u, err := url.Parse(s)
	if err != nil || !printableASCII(s) || len(s) > 255 || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.Contains(s, "#") || u.Hostname() == "" {
		return errors.New(want)
	}
	h := u.Hostname()
	if _, err := netip.ParseAddr(h); err != nil && validDomain(strings.ToLower(h)) != nil {
		return errors.New(want)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New(want)
		}
	}
	return nil
}

// TailnetControlHost is the host (and port, when it names one) the
// tailnet's key is sent to under controlURL, lowercase: Tailscale's for "".
// It is what a hold shows of the server; "" for a URL that is none.
func TailnetControlHost(controlURL string) string {
	if controlURL == "" {
		return DefaultTailnetControlHost
	}
	u, err := url.Parse(controlURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Host)
}

// TailnetControlServer is controlURL as the key's server compares: its
// scheme, its host in lowercase and its path without a trailing slash.
// Two URLs of one server are equal.
func TailnetControlServer(controlURL string) string {
	if controlURL == "" {
		return "https://" + DefaultTailnetControlHost
	}
	u, err := url.Parse(controlURL)
	if err != nil {
		return controlURL
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.EscapedPath(), "/")
}

// printableASCII reports whether s is printable ASCII without a space
// (0x21 to 0x7e): what a value of sg-tailnet's environment may hold, so
// that no split on spaces (containerboot splits TS_EXTRA_ARGS on every
// Unicode space) makes a flag of a part of it.
func printableASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// validTailnetAuthKey is a secret (never empty) that reaches sg-tailnet's
// env: printable ASCII alone (printableASCII). A refusal never repeats it.
func validTailnetAuthKey(s string) error {
	if err := validSecret(s); err != nil {
		return err
	}
	if !printableASCII(s) || len(s) > 512 {
		return errors.New("must be the auth key as the tailnet's admin gave it: printable ASCII, no spaces, at most 512 characters")
	}
	return nil
}

// validTailnetHostname is "" (sheerglass-<ingress node>) or one lowercase
// DNS label, which the tailnet's MagicDNS names the node by: ASCII alone,
// as it reaches sg-tailnet's env (TS_HOSTNAME).
func validTailnetHostname(s string) error {
	if s == "" || dnsLabelRe.MatchString(s) {
		return nil
	}
	return fmt.Errorf("%q must be a lowercase DNS label, like sheerglass-box: letters, digits and hyphens, at most 63, not beginning or ending with a hyphen", s)
}

// validTailnetSubnet is an IPv4 /29 in a private range, written without
// host bits: the pair network, sg-tailnet at .2 and its Caddy at .3, as an
// app's pinned network is checked.
func validTailnetSubnet(s string) error {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil || !p.Addr().Is4() || p.Bits() != 29:
		return fmt.Errorf("%q must be an IPv4 /29, like %s", s, DefaultTailnetSubnet)
	case p != p.Masked():
		return fmt.Errorf("%q has host bits set: write %s", s, p.Masked())
	case !spec.InPrivateIPv4(p):
		return fmt.Errorf("%q is not in a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)", s)
	}
	return nil
}

// validPublicHostname accepts "" (no hostname) or a lowercase host name of
// at least two labels.
func validPublicHostname(s string) error {
	if s == "" {
		return nil
	}
	if err := validDomain(s); err != nil {
		return fmt.Errorf("%q must be a lowercase host name such as sheerglass.example.net (no scheme, port or path)", s)
	}
	return nil
}

// DefaultMaxGrantDays is agents.max_grant_days unset: 30 days.
const DefaultMaxGrantDays = 30

// validMaxGrantDays allows 1 to 365 days.
func validMaxGrantDays(d int) error {
	if d < 1 || d > 365 {
		return errors.New("must be between 1 and 365 days")
	}
	return nil
}

// validExtraRisky checks the shape of agents.extra_risky: names of API
// actions, each once. Whether a name is a real action is checked by the API
// at save (the settings package does not know the actions).
func validExtraRisky(names []string) error {
	seen := map[string]bool{}
	for _, n := range names {
		switch {
		case n == "" || len(n) > 64 || strings.ContainsFunc(n, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }):
			return fmt.Errorf("%q is not an action name", n)
		case seen[n]:
			return fmt.Errorf("%q is listed twice", n)
		}
		seen[n] = true
	}
	return nil
}

// repoURL reports whether repo names a restic backend ("s3:...",
// "sftp:..."), as backup.Restic tells it, rather than a path.
func repoURL(repo string) bool {
	scheme, _, ok := strings.Cut(repo, ":")
	if !ok || len(scheme) < 2 {
		return false
	}
	for _, c := range scheme {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// validHostName accepts a host name of lowercase DNS labels (one label is
// allowed: a LAN name) or an IP address, with no scheme, port or path.
func validHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	for _, l := range strings.Split(s, ".") {
		if !dnsLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// validMailHost accepts "" (the box's mail server) or a host name or
// address.
func validMailHost(s string) error {
	if s != "" && !validHostName(s) {
		return fmt.Errorf("%q must be a lowercase host name or an address, such as smtp.example.net (no scheme, port or path)", s)
	}
	return nil
}

// validMailUser accepts a user name with no control characters.
func validMailUser(s string) error {
	if len(s) > 254 || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("must be a user name of at most 254 characters, with no line breaks")
	}
	return nil
}

// validMailFrom accepts "" or one address, bare or with a display name,
// on one line.
func validMailFrom(s string) error {
	if s == "" {
		return nil
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("must be one address on one line")
	}
	if _, err := mail.ParseAddress(s); err != nil {
		return fmt.Errorf("%q must be an address such as notifications@example.net or SheerGlass <notifications@example.net>", s)
	}
	return nil
}

func validMailTLS(s string) error {
	switch s {
	case SMTPStartTLS, SMTPTLS, SMTPNone:
		return nil
	}
	return fmt.Errorf("%q must be %s, %s or %s", s, SMTPStartTLS, SMTPTLS, SMTPNone)
}

// validAllowedHosts accepts host names and addresses, each once.
func validAllowedHosts(hs []string) error {
	seen := map[string]bool{}
	for _, h := range hs {
		switch {
		case !validHostName(h):
			return fmt.Errorf("%q must be a lowercase host name or an address (no scheme, port or path)", h)
		case seen[h]:
			return fmt.Errorf("%q is listed twice", h)
		}
		seen[h] = true
	}
	return nil
}

// cleanupTimeRe is cleanup.time's form: HH:MM, 00:00 to 23:59.
var cleanupTimeRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func validCleanupTime(s string) error {
	if !cleanupTimeRe.MatchString(s) {
		return fmt.Errorf("%q must be a time of day as HH:MM, from 00:00 to 23:59", s)
	}
	return nil
}

func validCleanupThreshold(p int) error {
	if p < 50 || p > 99 {
		return fmt.Errorf("%d is out of range (50-99)", p)
	}
	return nil
}

func validCleanupKeep(n int) error {
	if n < 1 || n > 20 {
		return fmt.Errorf("%d is out of range (1-20)", n)
	}
	return nil
}
