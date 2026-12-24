package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadServerDefaults(t *testing.T) {
	s, err := LoadServer(write(t, "listen: 127.0.0.1:8080\nstate_dir: /var/lib/sheerglassd\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := Server{OrgDefault: "default", Listen: "127.0.0.1:8080", StateDir: "/var/lib/sheerglassd", ResticPath: DefaultResticPath}
	if *s != want {
		t.Errorf("Server = %+v, want %+v", *s, want)
	}
	s, err = LoadServer(write(t, "org_default: acme\nrestic_path: /usr/local/bin/restic\n"))
	if err != nil || s.OrgDefault != "acme" || s.ResticPath != "/usr/local/bin/restic" {
		t.Errorf("Server = %+v, err %v", s, err)
	}
}

func TestLoadServerDoesNotRequireDomain(t *testing.T) {
	s, err := LoadServer(write(t, "listen: 127.0.0.1:8080\n"))
	if err != nil {
		t.Fatalf("a bootstrap-only config was refused: %v", err)
	}
	if s.Listen != "127.0.0.1:8080" {
		t.Errorf("listen = %q", s.Listen)
	}
}

// legacyBody sets every key the old sheerglassd.yaml had, some of them to
// values the old loader would have refused: LoadServer must not care.
const legacyBody = `org_default: default
listen: 127.0.0.1:8080
state_dir: /var/lib/sheerglassd
restic_path: restic
domain: example.test
registry: registry.example.test/team
cloudflare:
  account_id: acc
  zone_id: zone
  api_token_file: /etc/sheerglass/cloudflare.token
ingress:
  node: box
  edge_subnet: nope
  local_port: 70000
  caddy_image: caddy:2
  cloudflared_image: cloudflare/cloudflared:latest
backup:
  self_target: offsite
  schedule: nightly
  targets:
    - {name: offsite, repo: /x, password_secret: lower}
telemetry:
  node: box
  images:
    otel: o
  metrics_retention: forever
  logs_retention: 0d
  vm_port: 70000
  vl_port: 70000
sizes:
  small:
    memory_mb: 768
`

func TestLoadServerIgnoresLegacyKeys(t *testing.T) {
	s, err := LoadServer(write(t, legacyBody))
	if err != nil {
		t.Fatalf("legacy keys broke the bootstrap load: %v", err)
	}
	want := Server{OrgDefault: "default", Listen: "127.0.0.1:8080", StateDir: "/var/lib/sheerglassd", ResticPath: "restic"}
	if *s != want {
		t.Errorf("Server = %+v, want %+v", *s, want)
	}
}

func TestLoadLegacyListsKeys(t *testing.T) {
	p := write(t, legacyBody)
	l, err := LoadLegacy(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"domain", "registry",
		"cloudflare.account_id", "cloudflare.zones", "cloudflare.api_token",
		"ingress.node", "ingress.edge_subnet", "ingress.local_port", "ingress.caddy_image", "ingress.cloudflared_image",
		"backup.schedule", "backup.targets", "backup.self_target",
		"telemetry.node", "telemetry.images", "telemetry.metrics_retention", "telemetry.logs_retention",
		"telemetry.vm_port", "telemetry.vl_port",
		"sizes",
	}
	if !slices.Equal(l.Keys, want) {
		t.Errorf("Keys = %q\nwant %q", l.Keys, want)
	}
	if l.Path != p || l.Domain != "example.test" || l.Registry != "registry.example.test/team" ||
		l.Cloudflare.APITokenFile != "/etc/sheerglass/cloudflare.token" || l.Ingress.LocalPort != 70000 ||
		l.Backup.Schedule != "nightly" || l.Telemetry.Images["otel"] != "o" {
		t.Errorf("Legacy = %+v", l)
	}
	// Sizes merge onto the defaults, field by field.
	if l.Sizes["small"] != (Size{0.5, 768}) || l.Sizes["medium"] != (Size{1, 1024}) || l.Sizes["large"] != (Size{2, 4096}) {
		t.Errorf("sizes = %+v", l.Sizes)
	}

	// A bootstrap-only file sets no legacy key; a partial one lists what it sets.
	l, err = LoadLegacy(write(t, "listen: 127.0.0.1:8080\nstate_dir: /s\n"))
	if err != nil || len(l.Keys) != 0 {
		t.Errorf("bootstrap-only Keys = %v, err %v", l, err)
	}
	l, err = LoadLegacy(write(t, "domain: example.test\ningress:\n  node: box\ncloudflare:\n  account_id: acc\n"))
	if err != nil || !slices.Equal(l.Keys, []string{"domain", "cloudflare.account_id", "ingress.node"}) {
		t.Errorf("partial Keys = %v, err %v", l, err)
	}
	if _, err := LoadLegacy(write(t, "ingress: [1, 2]\n")); err == nil {
		t.Error("an unparsable legacy file loaded")
	}
}

func TestLoadAgentDefaults(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://127.0.0.1:7700\ndata_root: /srv/sg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Location != "datacenter" || a.Availability != "always-on" {
		t.Errorf("location/availability = %q/%q", a.Location, a.Availability)
	}
}

func TestLoadAgentAcceptsValidValues(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nlocation: home\navailability: best-effort\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Location != "home" || a.Availability != "best-effort" {
		t.Errorf("location/availability = %q/%q", a.Location, a.Availability)
	}
}

func TestLoadAgentRejects(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{"server: http://s\ndata_root: /srv/sg\n", "node_name"},
		{"node_name: n1\ndata_root: /srv/sg\n", "server"},
		{"node_name: n1\nserver: http://s\ndata_root: /srv/sg\nlocation: cloud\n", "location"},
		{"node_name: n1\nserver: http://s\ndata_root: /srv/sg\navailability: sometimes\n", "availability"},
		{"node_name: n1\nserver: http://s\n", "data_root is required"},
		{"node_name: n1\nserver: http://s\ndata_root: srv/sg\n", "absolute"},
		{"node_name: n1\nserver: http://s\ndata_root: /srv/sg\nimport_roots: [data]\n", "import_roots"},
		{"node_name: n1\nserver: http://s\ndata_root: /srv/sg\nimport_roots: [/]\n", "import_roots"},
	} {
		_, err := LoadAgent(write(t, c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want mention of %s", c.body, err, c.want)
		}
	}
}

// The Docker socket goes only into the images agent.yaml names, none by
// default.
func TestLoadAgentDockerSocketImages(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.DockerSocketImages) != 0 {
		t.Errorf("default docker_socket_images = %q, want none", a.DockerSocketImages)
	}
	const img = "otel/opentelemetry-collector-contrib@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	a, err = LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\ndocker_socket_images: [\""+img+"\"]\n"))
	if err != nil || !slices.Equal(a.DockerSocketImages, []string{img}) {
		t.Errorf("docker_socket_images = %v, %v", a, err)
	}
	for _, bad := range []string{`[""]`, `["a b"]`} {
		if _, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\ndocker_socket_images: "+bad+"\n")); err == nil ||
			!strings.Contains(err.Error(), "docker_socket_images") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

// backup_timeout is a duration of at least a minute; 0 leaves the default.
func TestLoadAgentBackupTimeout(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\n"))
	if err != nil || a.BackupTimeout != 0 {
		t.Fatalf("default backup_timeout = %v, %v", a, err)
	}
	a, err = LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_timeout: 12h\n"))
	if err != nil || a.BackupTimeout != 12*time.Hour {
		t.Errorf("backup_timeout = %v, %v", a, err)
	}
	if _, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_timeout: 5s\n")); err == nil ||
		!strings.Contains(err.Error(), "backup_timeout") {
		t.Errorf("5s: err = %v", err)
	}
}

// backup_long_timeout is a duration of at least a minute; 0 leaves the
// default.
func TestLoadAgentBackupLongTimeout(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\n"))
	if err != nil || a.BackupLongTimeout != 0 {
		t.Fatalf("default backup_long_timeout = %v, %v", a, err)
	}
	a, err = LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_long_timeout: 72h\n"))
	if err != nil || a.BackupLongTimeout != 72*time.Hour {
		t.Errorf("backup_long_timeout = %v, %v", a, err)
	}
	if _, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_long_timeout: 5s\n")); err == nil ||
		!strings.Contains(err.Error(), "backup_long_timeout") {
		t.Errorf("5s: err = %v", err)
	}
}

// backup_allow_symlink_follow is off unless set.
func TestLoadAgentSymlinkFollowIsOff(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\n"))
	if err != nil || a.BackupAllowSymlinkFollow {
		t.Fatalf("default backup_allow_symlink_follow = %v, %v", a, err)
	}
	a, err = LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_allow_symlink_follow: true\n"))
	if err != nil || !a.BackupAllowSymlinkFollow {
		t.Errorf("backup_allow_symlink_follow = %v, %v", a, err)
	}
}

// backup_hosts maps an sftp host alias or an rclone remote to its host.
func TestLoadAgentBackupHosts(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_hosts: {gdrive: www.googleapis.com}\n"))
	if err != nil || a.BackupHosts["gdrive"] != "www.googleapis.com" {
		t.Fatalf("backup_hosts = %v, %v", a, err)
	}
	for _, bad := range []string{"{gdrive: ''}", "{gdrive: 'https://x/y'}", "{gdrive: 'a b'}"} {
		if _, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nbackup_hosts: "+bad+"\n")); err == nil ||
			!strings.Contains(err.Error(), "backup_hosts") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}

func TestLoadAgentRegistryAuthFile(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.RegistryAuthFile != "/root/.docker/config.json" {
		t.Errorf("default registry_auth_file = %q", a.RegistryAuthFile)
	}
	a, err = LoadAgent(write(t, "node_name: n1\nserver: http://s\ndata_root: /srv/sg\nregistry_auth_file: /etc/sheerglass/registry.json\n"))
	if err != nil || a.RegistryAuthFile != "/etc/sheerglass/registry.json" {
		t.Errorf("registry_auth_file = %v, %v", a, err)
	}
}

func TestAgentResticPath(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: box\nserver: http://x\ndata_root: /srv/sg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.ResticPath != DefaultResticPath {
		t.Errorf("restic path %q", a.ResticPath)
	}
	a, err = LoadAgent(write(t, "node_name: box\nserver: http://x\ndata_root: /srv/sg\nrestic_path: /opt/restic\n"))
	if err != nil || a.ResticPath != "/opt/restic" {
		t.Errorf("restic path %q, err %v", a.ResticPath, err)
	}
}

func TestAgentRsyncPath(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: box\nserver: http://x\ndata_root: /srv/sg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.RsyncPath != "rsync" {
		t.Errorf("rsync path %q, want rsync", a.RsyncPath)
	}
	a, err = LoadAgent(write(t, "node_name: box\nserver: http://x\ndata_root: /srv/sg\nrsync_path: /usr/local/bin/rsync\n"))
	if err != nil || a.RsyncPath != "/usr/local/bin/rsync" {
		t.Errorf("rsync path %q, err %v", a.RsyncPath, err)
	}
}

func TestAgentImportRoots(t *testing.T) {
	a, err := LoadAgent(write(t, "node_name: box\nserver: http://x\ndata_root: /srv/sg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.ImportRoots) != 0 {
		t.Errorf("default import_roots = %q, want none", a.ImportRoots)
	}
	a, err = LoadAgent(write(t, "node_name: box\nserver: http://x\ndata_root: /srv/sg\nimport_roots: [/data, /mnt/old]\n"))
	if err != nil || len(a.ImportRoots) != 2 || a.ImportRoots[0] != "/data" || a.ImportRoots[1] != "/mnt/old" {
		t.Errorf("import_roots = %v, %v", a, err)
	}
}

func TestLegacyPath(t *testing.T) {
	for key, want := range map[string]string{
		"cloudflare.api_token": "cloudflare.api_token_file",
		"cloudflare.zones":     "cloudflare.zone_id",
		"domain":               "domain",
		"telemetry.images":     "telemetry.images",
	} {
		if got := LegacyPath(key); got != want {
			t.Errorf("LegacyPath(%s) = %s, want %s", key, got, want)
		}
	}
}

func TestLoadServerReadsPublicListen(t *testing.T) {
	s, err := LoadServer(write(t, "listen: 127.0.0.1:8080\npublic_listen: 10.254.254.1:7701\n"))
	if err != nil || s.PublicListen != "10.254.254.1:7701" {
		t.Errorf("public_listen = %q, %v", s.PublicListen, err)
	}
	s, err = LoadServer(write(t, "listen: 127.0.0.1:8080\n"))
	if err != nil || s.PublicListen != "" {
		t.Errorf("unset public_listen = %q, %v", s.PublicListen, err)
	}
}
