package api

import (
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Messages as Docker, the driver and the agent word them, by the reason
// each has. The container is sg-shop-web, of image registry.example.net/shop:2.
var reasonSamples = map[string][]string{
	"network held by a run": {"network sg-shop must be recreated (subnet changed) but run rn-00000000000000a1 uses it; " +
		"sheerglass runs stop rn-00000000000000a1 stops it, and the change can be applied once the run ends: a run container uses the network"},
	"network held by a foreign container": {"network sg-shop must be recreated (subnet changed) but other, which SheerGlass does not manage, uses it"},
	"name held by a foreign object": {"container sg-shop-web exists and is not managed by SheerGlass; rename or remove it by hand",
		"container sg-shop-web exists and is a run container; network sg-shop exists and is not managed by SheerGlass; rename or remove it by hand"},
	"dependency cycle":       {"dependency cycle: sg-a -> sg-b -> sg-a"},
	"dependency stopped":     {"dependency sg-shop-db not ready after 2m0s (not running)"},
	"dependency not ready":   {"dependency sg-shop-db not ready after 2m0s (health starting)"},
	"dependency not checked": {"dependency sg-shop-db: inspect: Error response from daemon: No such container: sg-shop-db"},
	"no health check":        {"new container: no health check: running is not healthy; removed it, the running one is kept"},
	"stopped by itself":      {"not healthy after 2m0s (not running)", "new container: not healthy after 2m0s (not running); removed it, the running one is kept"},
	"unhealthy": {"not healthy after 1m0s (health unhealthy)", "health check in sg-shop-web failed (exit code 7)",
		"health check in sg-shop-web failed (the check did not finish within 10s)"},
	"health check not run":               {"health check in sg-shop-web failed (the check could not be started)"},
	"image not open to the organisation": {"image registry.example.net/shop:2 is on this node, but this organisation's registry login gives no access to it"},
	"image access not checked": {"image registry.example.net/shop:2: cannot check this organisation's access to it: context deadline exceeded",
		"image registry.example.net/shop:2: cannot check this organisation's access to it: context canceled"},
	"registry login file": {"pull image registry.example.net/shop:2: registry auth file /root/.docker/config.json is not valid JSON",
		"pull image registry.example.net/shop:2: registry auth file /root/.docker/config.json: open /root/.docker/config.json: permission denied"},
	"environment refused": {"create: env has an empty variable name", "create: env variable TIMEOUT has a value containing a NUL byte",
		`create: env variable name "A=…" contains '='`},
	"port wanted twice": {"host port 8080 is also wanted by container sg-b"},
	"port not valid":    {"invalid port binding 0->0", `port 8080: host ip "x" is not an IP address`},
	"fixed address refused": {"address 10.0.0.9 on sg-edge: not in 10.1.0.0/16", "alternate address 10.0.0.9 on sg-edge: also wanted by container sg-b",
		`create: network sg-edge: address "10.0.0": ParseAddr("10.0.0"): IPv4 address too short`,
		"start: Error response from daemon: invalid config for network sg-edge: invalid endpoint settings:\nuser specified IP address is supported only when connecting to networks with user configured subnets"},
	"network settings refused": {`network sg-shop: subnet "x": netip.ParsePrefix("x"): no '/'`, `network sg-shop: range "10.0.0.0/24" must lie inside its pinned IPv4 subnet`},
	"pinned range used on the node": {`network sg-aa-shop-default: pinned range 192.168.77.0/30 overlaps what the node uses: 192.168.77.0/24 on eth1`,
		`network sg-aa-shop-default: pinned range 10.44.0.0/24 overlaps what the node uses: the control plane's address 10.44.0.9`,
		`network sg-aa-shop-default: pinned range 172.28.0.0/25 overlaps what the node uses: another network's range 172.28.0.0/24`,
		`network sg-aa-shop-default: pinned range 10.0.9.0/29 overlaps what the node uses: the gateway 10.0.9.1 on eth0`,
		`network sg-aa-shop-default: pinned range 10.99.0.0/28 overlaps what the node uses: the host of backup target offsite, 10.99.0.4`,
		`network sg-aa-shop-default: pinned range 10.53.0.0/30 overlaps what the node uses: its DNS resolver, 10.53.0.2`,
		`network sg-aa-shop-default: pinned range 172.30.5.0/24 overlaps what the node uses: the registry registry.example.net, 172.30.5.7`},
	"node's ranges unread": {`network sg-aa-shop-default: pinned range 172.29.0.0/24: the node's addresses and routes can't be read: ip -4 route: exit status 1`,
		`network sg-aa-shop-default: pinned range 172.29.0.0/24,fd00:1::/64: the control plane's address can't be found: lookup cp.example: no such host`,
		`network sg-aa-shop-default: pinned range 172.29.0.0/24: the addresses the node reaches can't be told: the host of backup target offsite can't be resolved: lookup backup.lan: no such host`,
		`network sg-aa-shop-default: pinned range 172.29.0.0/24: the addresses the node reaches can't be told: its DNS resolvers: systemd-resolved's servers: open /run/systemd/resolve/resolv.conf: no such file or directory`},
	"pull given up": {"pull image registry.example.net/shop:2: the pull made no progress for 5m0s",
		"pull image registry.example.net/shop:2: the pull took too long in 1h0m0s"},
	"registry check given up": {"pull image registry.example.net/shop:2: the registry did not answer in 5m0s"},
	"pull given up earlier": {"pull image registry.example.net/shop:2: the pull was given up earlier; it is tried again after 2026-12-23T10:15:00Z",
		"pull image registry.example.net/shop:2: the pull was given up earlier; it is tried again after 2026-12-23T10:15:00Z, or at the app's next deploy"},
	"pull not recognised":            {"pull image registry.example.net/shop:2: the pull failed for a reason that the node does not keep"},
	"image being pulled":             {"the image registry.example.net/shop:2 is being pulled"},
	"app waits for an image":         {"another container of its app waits for its image"},
	"network kept for a waiting app": {"its network sg-erin-shop-default is kept as it is while an app on it waits for its image"},
	"registry not reached": {"pull image registry.example.net/shop:2: the registry registry.example.net: nothing is sent there: its address 10.99.0.5 is in the range of a network on the node",
		"image registry.example.net/shop:2: the registry registry.example.net: nothing is sent there: it can't be resolved, and a network on the node pins a range",
		"pull image nginx:1: docker's registry mirrors: nothing is sent there: they can't be read"},
	"network kept for a held app": {"not applied: its network sg-edge is kept as it is, as an app held back runs on it"},
	"app held back":               {"not applied: another container of its app could not be applied, so the app is left as it was"},
	"update not confirmed yet":    {"the new container of its update is not confirmed ready yet"},
	"update undone":               {"the new container did not get ready after its update; the old container was started again"},
	// The runtime's words (internal/runtime/docker, netns.go), as they are.
	"tailnet engine too old":  {"tailnet-engine-too-old: not started: Docker keeps the default route of its network namespace on its gateway network only from Docker 28 (API 1.48) on"},
	"tailnet route unsafe":    {"tailnet-route-unsafe: stopped: a default route of its network namespace went through another network than its gateway network; tried again once its config or networks change"},
	"tailnet route unread":    {"tailnet-route-unread: stopped: the routes of its network namespace could not be read; tried again within a minute"},
	"tailnet route foreign":   {"tailnet-route-foreign: stopped: the process Docker names for its network namespace is in another namespace on the host (Docker runs in a pid namespace of its own), so its routes could not be read; tried again within a minute"},
	"volume settings refused": {`volume sg-v: path "/etc" is not inside /srv/sheerglass/volumes`, `volume sg-v: owner "www" is not numeric uid:gid`},
	"file settings refused": {`file "/etc/a" appears twice`, `files "/etc" and "/opt/b": all files must be in one directory`,
		`data root "srv" is not an absolute path; set data_root in agent.yaml`},
	"mount refused":                {`mount at "x": the container path must be absolute`, "mounts volume sg-v, which is not in the assignment"},
	"network not given":            {"joins network sg-n, which is not in the assignment"},
	"sealed values":                {"cannot open sealed container sg-shop-web env TOKEN (sealed to key abc)"},
	"would remove every container": {"generation 3 would remove all 4 running containers; redeploy with confirm_remove_all to allow it"},
	"older assignment":             {"generation 3 is not newer than applied generation 4"},
	"assignment not saved":         {"cannot persist it: write /var/lib/sheerglass-agent/assignment.json: no space left on device"},
	"run past its deadline":        {"the run's deadline passed before it could start"},
	"run's container gone":         {"the run's container disappeared", "the run's container was not found on the node"},
	"run never started":            {"the container never started"},
	"run not complete":             {"run rn-00000000000000a1: no command"},
	"image record unreadable":      {"images.json cannot be read: nothing is removed without the image record"},
	"agent fault":                  {"recovered from a panic: runtime error: index out of range [3] with length 3"},
	"replaced container left": {"rolled start-first, but the old container sg-shop-web-old-a1b2 was not removed: stop: context deadline exceeded",
		"rolled start-first, but the old container sg-shop-web-old-a1b2 was not removed: remove: Error response from daemon: permission denied"},
	"update half done": {"rename sg-shop-web-next-a1 to sg-shop-web: context canceled; renaming the old container back failed too (context canceled): " +
		"sg-shop-web-old-a1 and sg-shop-web-next-a1 both run; the next apply gives the name to sg-shop-web-next-a1 if it is ready, else back to sg-shop-web-old-a1"},
	"rename refused": {"it mounts a volume or a host directory, and such a container keeps its name", "it is not the same service's container",
		"a container SheerGlass does not manage holds that name"},
	"list not complete":     {"list images: the engine listed an image without an ID", "list containers: the engine names no image ID for container abc"},
	"container name in use": {`create: Error response from daemon: Conflict. The container name "/sg-x" is already in use by container "abc". You have to remove (or rename) that container to be able to reuse that name.`},
	"memory limit": {"start: Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: " +
		"unable to start container process: container init was OOM-killed (memory limit too low?): unknown",
		"create: Error response from daemon: Minimum memory limit allowed is 6MB"},
	"working directory": {`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: chdir to cwd ("/app") set in config.json failed: no such file or directory: unknown`,
		`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: chdir to cwd ("/app") set in config.json failed: permission denied: unknown`},
	"agent not allowed": {"list containers: permission denied while trying to connect to the docker API at unix:///var/run/docker.sock"},
	"versions apart":    {"list containers: Error response from daemon: client version 1.52 is too new. Maximum supported API version is 1.43"},
	"docker too old": {"create: Error response from daemon: Container cannot be connected to network endpoints: sg-edge, sg-k3f9q2-shop-default",
		"create: Docker before 25 (API 1.44) cannot create a container on more than one network, and this one speaks API 1.41: Error response from daemon: Container cannot be connected to network endpoints: sg-edge, sg-shop"},
	"no address left": {"start: Error response from daemon: failed to set up container networking: no available IPv4 addresses on this network's address pools: sg-shop (abc)"},
	"fixed address taken": {"join network sg-shop: Error response from daemon: Address already in use",
		"start: Error response from daemon: failed to set up container networking: Address already in use"},
	"cancelled": {"stop: context canceled", "not healthy (health starting): context canceled", "health check in sg-shop-web: context canceled",
		"pull image registry.example.net/shop:2: context canceled", "health check in sg-shop-web failed (the check was cancelled)"},

	"no space":      {"pull image registry.example.net/shop:2: write /var/lib/docker/tmp/x: no space left on device", "file /etc/app.conf: write /srv/x/app.conf: no space left on device"},
	"disk quota":    {"volume sg-v: mkdir /srv/x: disk quota exceeded"},
	"out of memory": {"start: Error response from daemon: OCI runtime create failed: fork/exec /usr/bin/runc: cannot allocate memory: unknown"},
	"rate limit":    {"pull image nginx:1: Error response from daemon: toomanyrequests: You have reached your unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit"},
	"login refused": {"pull image registry.example.net/shop:2: Error response from daemon: pull access denied for shop, repository does not exist or may require 'docker login': denied: requested access to the resource is denied",
		"pull image registry.example.net/shop:2: Error response from daemon: unauthorized: authentication required",
		"pull image ghcr.io/acme/shop:2: denied",
		"pull image registry.gitlab.com/acme/shop:2: Error response from daemon: error from registry: access forbidden",
		`pull image europe-docker.pkg.dev/acme/a/shop:2: Error response from daemon: failed to resolve reference "europe-docker.pkg.dev/acme/a/shop:2": error from registry: Unauthenticated request. Unauthenticated requests do not have permission "artifactregistry.repositories.downloadArtifacts" on resource "projects/acme/locations/europe/repositories/a" (or it may not exist)`,
		`pull image ghcr.io/acme/shop:2: Error response from daemon: Head "https://ghcr.io/v2/acme/shop/manifests/2": denied: denied`,
		"pull image ghcr.io/acme/shop:2: Error response from daemon: error from registry: denied\ndenied",
		"pull image ghcr.io/acme/shop:2: Error response from daemon: denied: permission_denied: The token provided does not match expected scopes.",
		`pull image registry.example.net/shop:2: Error response from daemon: Head "https://registry.example.net/v2/shop/manifests/2": no basic auth credentials`,
		`pull image registry.example.net/shop:2: failed to resolve reference "registry.example.net/shop:2": unexpected status from HEAD request to https://registry.example.net/v2/shop/manifests/2: 403 Forbidden`},
	"image missing": {"pull image registry.example.net/shop:2: Error response from daemon: manifest unknown",
		"pull image nginx:nope: Error response from daemon: manifest for nginx:nope not found: manifest unknown: manifest unknown",
		`pull image registry.example.net/shop:2: Error response from daemon: failed to resolve reference "registry.example.net/shop:2": registry.example.net/shop:2: not found`},
	"image not on the node": {"create: Error response from daemon: No such image: registry.example.net/shop:2",
		"inspect image registry.example.net/shop:2: Error response from daemon: No such image: registry.example.net/shop:2"},
	"image name not valid":    {"pull image Shop:2: invalid reference format: repository name must be lowercase"},
	"wrong processor":         {"pull image registry.example.net/shop:2: Error response from daemon: no matching manifest for linux/arm64/v8 in the manifest list entries"},
	"command cannot run here": {`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: exec /entrypoint.sh: exec format error: unknown`},
	"registry not trusted": {`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": tls: failed to verify certificate: x509: certificate signed by unknown authority`,
		`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": http: server gave HTTP response to HTTPS client`},
	"registry unreachable": {`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": dial tcp: lookup registry.example.net on 127.0.0.53:53: no such host`,
		`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": dial tcp 192.0.2.1:443: connect: connection refused`,
		`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": net/http: TLS handshake timeout`,
		`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
		`pull image registry.example.net/shop:2: Error response from daemon: Get "https://registry.example.net/v2/": EOF`},
	"registry fault": {`pull image registry.example.net/shop:2: Error response from daemon: received unexpected HTTP status: 503 Service Unavailable`},
	"port in use": {"port :8443 is held by container other", "port :8443 is held by a host process", "port 0.0.0.0:9999 is held by container sg-acme-web",
		"start: Error response from daemon: driver failed programming external connectivity on endpoint sg-shop-web (abc): Bind for 0.0.0.0:8443 failed: port is already allocated",
		"start: Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint sg-shop-web (abc): failed to bind host port for 0.0.0.0:8443:172.18.0.2:80/tcp: address already in use",
		"start: Error response from daemon: driver failed programming external connectivity on endpoint sg-shop-web (abc): Error starting userland proxy: listen tcp4 0.0.0.0:8443: bind: address already in use"},
	"port address not on the node": {"port 10.9.9.9:80 cannot be bound: listen tcp 10.9.9.9:80: bind: cannot assign requested address",
		"start: Error response from daemon: driver failed programming external connectivity on endpoint sg-shop-web (abc): failed to bind host port for 10.9.9.9:8443:172.18.0.2:80/tcp: cannot assign requested address"},
	"port not allowed": {"port :80 cannot be bound: listen tcp :80: bind: permission denied"},
	"address ranges": {"create network sg-shop: Error response from daemon: Pool overlaps with other one on this address space",
		"create network sg-shop: Error response from daemon: all predefined address pools have been fully subnetted",
		"create network sg-shop: Error response from daemon: could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network"},
	"command missing": {`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: exec: "serve": executable file not found in $PATH: unknown`,
		`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: exec: "/app": stat /app: no such file or directory: unknown`,
		`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: exec: "bin/timeout": stat bin/timeout: no such file or directory: unknown`,
		"start: Error response from daemon: OCI runtime create failed: exec /entrypoint.sh: no such file or directory: unknown"},
	"command not executable": {`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: exec: "/entrypoint.sh": permission denied: unknown`,
		`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: exec: "/app": is a directory: unknown`},
	"mount source missing": {`start: Error response from daemon: OCI runtime create failed: runc create failed: unable to start container process: error during container init: error mounting "/srv/a" to rootfs at "/data": mount src=/srv/a, dst=/data, dstFd=/proc/thread-self/fd/11, flags=MS_BIND|MS_REC: no such file or directory: unknown`,
		`start: Error response from daemon: OCI runtime create failed: rootfs_linux.go:75: mounting "/srv/a" to rootfs at "/data" caused: stat /srv/a: no such file or directory: unknown`,
		`create: Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /srv/a`},
	"mount of two kinds": {`start: Error response from daemon: OCI runtime create failed: error mounting "/srv/a" to rootfs at "/etc/app.conf": mount src=/srv/a, dst=/etc/app.conf, flags=MS_BIND: not a directory: unknown: Are you trying to mount a directory onto a file (or vice-versa)? Check if the specified host path exists and is the expected type`},
	"mount not allowed":  {`start: Error response from daemon: OCI runtime create failed: error mounting "/srv/a" to rootfs at "/data": mount src=/srv/a, dst=/data: operation not permitted: unknown`},
	"device missing": {`start: Error response from daemon: could not select device driver "nvidia" with capabilities: [[gpu]]`,
		"start: Error response from daemon: OCI runtime create failed: error running prestart hook #0: exit status 1, stdout: , stderr: Auto-detected mode as 'legacy' nvidia-container-cli: initialization error: driver rpc error: unknown"},
	"network missing": {"start: Error response from daemon: network sg-shop not found", "network sg-shop does not exist",
		"start: Error response from daemon: failed to set up container networking: network 0f3a9c not found"},
	"volume missing":    {"volume sg-v has no directory at /srv/x", "create: Error response from daemon: get sg-v: no such volume"},
	"container missing": {"inspect: Error response from daemon: No such container: abc"},
	"removal under way": {"remove: Error response from daemon: removal of container abc is already in progress",
		"start: Error response from daemon: container is marked for removal and cannot be started"},
	"engine not answering": {"list containers: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
		"pull image registry.example.net/shop:2: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
		"list containers: failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory",
		`start: error during connect: Post "http://%2Fvar%2Frun%2Fdocker.sock/v1.43/containers/a/start": dial unix /var/run/docker.sock: connect: connection refused`},

	"permission denied":   {"volume sg-v: chown /srv/x: operation not permitted", "file /etc/a: open /srv/x/a: permission denied"},
	"read-only":           {"volume sg-v: mkdir /srv/x: read-only file system"},
	"pull timed out":      {"pull image registry.example.net/shop:2: context deadline exceeded"},
	"timed out":           {"start: context deadline exceeded", "inspect image registry.example.net/shop:2: context deadline exceeded"},
	"port cannot be used": {"port :8443 cannot be bound: listen tcp :8443: socket: too many open files"},

	"mount":         {`start: Error response from daemon: OCI runtime create failed: error mounting "/srv/a" to rootfs at "/data": frobnication: unknown`},
	"files":         {"files directory: frobnication", "file /etc/app.conf: frobnication"},
	"volume":        {"volume sg-v: chown /srv/x: frobnication"},
	"network":       {"join network sg-shop: frobnication", "create network sg-shop: Error response from daemon: frobnication"},
	"list":          {"list containers: frobnication"},
	"image removal": {"untag registry.example.net/shop:1: Error response from daemon: conflict: unable to delete registry.example.net/shop:1 (must be forced) - container abc is using its referenced image def"},
	"rename": {"adopt leftover container sg-shop-web-next-a1: rename: frobnication", "rename the old container sg-shop-web-old-a1 back: frobnication",
		"rename the running container to sg-shop-web-old-a1: frobnication; new container removed it, the running one is kept"},
}

// Messages that are like one with a reason, and have none.
var noReason = []string{
	"frobnication failed",
	"start: Error response from daemon: OCI runtime create failed: mkdir /sys/fs/cgroup/memory/docker/abc: no space left on device: unknown",
	"start: Error response from daemon: i/o timeout",         // of what is not told
	"start: no space left on device; cannot allocate memory", // two causes of one strength
	"start: permission denied; context deadline exceeded",    // two weak ones
	"pull image registry.example.net/shop:2: Error response from daemon: layer sha256:ab: blob upload failed",
	`start: Error response from daemon: label "no space left on device" is not valid`, // quoted, so another's words
	"pull image registry.example.net/shop:2: request returned 500 Internal Server Error for API route and version http://%2Fvar%2Frun%2Fdocker.sock/v1.43/images/create, check if the server supports the requested API version",
	strings.Repeat("x ", maxReasonText) + "no space left on device",
}

// hostileNames are names that hold the words reasons look for.
var hostileNames = []string{"ghcr.io/acme/geofence:1", "ghcr.io/acme/tls-proxy:1", "nvcr.io/nvidia/cuda:12", "ghcr.io/acme/timeout:eof",
	"denied", "unauthorized", "read-only:1", "registry:2", "ghcr.io/running:1", "localhost/manifest:unknown",
	"timeout.example.net/denied/no-such-host:unauthorized", "unauthorized:denied", "x509/tls@sha256:abcd"}

func TestEveryDockerReason(t *testing.T) {
	const secret = "s3cret-in-the-message"
	subj := subject{name: "sg-shop-web", image: "registry.example.net/shop:2", ports: []model.PortBinding{{HostPort: 8443}}}
	names := append([]string{"sg-shop-web", "sg-shop-db", "sg-shop", "sg-v", "sg-edge"}, imageForms(subj.image)...)
	seen := map[string]bool{}
	for _, r := range dockerReasons {
		if seen[r.name] {
			t.Errorf("two reasons are called %q", r.name)
		}
		seen[r.name] = true
		if len(reasonSamples[r.name]) == 0 {
			t.Errorf("reason %q has no sample", r.name)
		}
		for _, sample := range reasonSamples[r.name] {
			bare := keptTail.ReplaceAllString(sample, "")
			// With and without the names known: an agent's message may
			// name what this server's records no longer do.
			for _, known := range [][]string{names, nil} {
				for _, text := range []string{bare, bare + " " + secret} {
					got, ok := findReason(plainText(text, known))
					if !ok || got.name != r.name {
						t.Errorf("%q: reason %q (found %v), want %q", text, got.name, ok, r.name)
					}
				}
			}
			for _, a := range []about{{names: names}, {names: names, assigned: true}} {
				got := classify(sample, subj, a)
				for _, bad := range []string{secret, "frobnication", "sg-", "9999", "rn-", "~", "not found", "no snapshot", "%s"} {
					if strings.Contains(got, bad) {
						t.Errorf("%q: the sentence holds %q: %q", sample, bad, got)
					}
				}
				if a.assigned && got != reasonUnknown && !strings.HasPrefix(got, assignmentFailed) && !strings.HasSuffix(sample, "is kept") {
					t.Errorf("%q, about the assignment: %q", sample, got)
				}
			}
		}
	}
	for name := range reasonSamples {
		if !seen[name] {
			t.Errorf("a sample for %q, which is no reason", name)
		}
	}
	for _, text := range noReason {
		if got := classify(text, subj, about{names: names}); got != reasonUnknown {
			t.Errorf("%.200q: %q, want the general sentence", text, got)
		}
	}
}

// What an image is called changes no reason, in a pull, a start or a
// cleanup, whether or not the server knows the image.
func TestNamesAreNoReason(t *testing.T) {
	for _, ref := range hostileNames {
		for _, c := range []struct{ text, reason string }{
			{"pull image %s: frobnication", ""},
			{"pull image %s: Error response from daemon: failed to resolve reference \"%s\": frobnication", ""},
			{"pull image %s: Error response from daemon: manifest for %s not found: manifest unknown", "image missing"},
			{"pull image %s: Error response from daemon: pull access denied for %s, repository does not exist or may require 'docker login'", "login refused"},
			{"inspect image %s: context deadline exceeded", "timed out"},
			{"create: Error response from daemon: No such image: %s", "image not on the node"},
			{"untag %s: Error response from daemon: conflict: unable to delete %s (must be forced)", "image removal"},
		} {
			for _, known := range [][]string{nil, imageForms(ref)} {
				text := strings.ReplaceAll(c.text, "%s", ref)
				if got, ok := findReason(plainText(text, known)); ok != (c.reason != "") || ok && got.name != c.reason {
					t.Errorf("%q (known %v): reason %q (%v), want %q", text, known != nil, got.name, ok, c.reason)
				}
			}
		}
	}
}

// An image called by a word that is also one of the message's changes no
// reason: the word is taken out only where the message names the image.
func TestImageCalledByAWord(t *testing.T) {
	for _, c := range []struct{ image, text, reason string }{
		{"registry:2", "image registry:2: the registry login gives no access to it", "image not open to the organisation"},
		{"registry:2", "pull image registry:2: Error response from daemon: error from registry: access forbidden", "login refused"},
		{"docker:dind", "start: permission denied while trying to connect to the docker API at unix:///var/run/docker.sock", "agent not allowed"},
		{"docker:dind", "list containers: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", "engine not answering"},
		{"ghcr.io/running:1", "not healthy after 2m0s (not running)", "stopped by itself"},
		{"permission", "start: open /srv/x: permission denied", "permission denied"},
		{"permission", "pull image permission: open /srv/x: permission denied", "permission denied"},
		{"read-only", "volume sg-v: mkdir /srv/x: read-only file system", "read-only"},
		{"denied", "pull image denied: Error response from daemon: pull access denied for denied, repository does not exist", "login refused"},
	} {
		for _, known := range [][]string{nil, imageForms(c.image)} {
			if got, ok := findReason(plainText(c.text, known)); !ok || got.name != c.reason {
				t.Errorf("%s: %q (known %v): reason %q (%v), want %q", c.image, c.text, known != nil, got.name, ok, c.reason)
			}
		}
	}
}

// A port is named only when the message and the container's own record have
// it: the whole address in the driver's words, the host port in Docker's.
func TestPortsNamed(t *testing.T) {
	two := subject{name: "sg-a", ports: []model.PortBinding{{HostPort: 8080}, {HostPort: 9443}, {HostIP: "10.0.0.1", HostPort: 80}}}
	const (
		inUse = "A host port it needs is already in use on the node"
		whole = assignmentFailed + "a host port in it is already in use"
	)
	for text, want := range map[string]string{
		"port :9443 is held by container sg-b":                                    whole + " (9443).",
		"port :7000 is held by container sg-b":                                    whole + ".",
		"port 10.0.0.1:80 is held by a host process":                              whole + " (80).",
		"port 10.0.0.2:80 is held by a host process":                              whole + ".",
		"port :8080 is held by container sg-b; port :9443 is held by container x": whole + " (8080, 9443).",
		// Another's part of the message is another's.
		"port :7000 cannot be bound: listen tcp :7000: bind: permission denied; port :8080 is held by a host process": whole + " (8080).",
		"start: Error response from daemon: Bind for 0.0.0.0:8080 failed: port is already allocated":                  inUse + " (8080).",
		"start: Error response from daemon: Bind for [::]:7000 failed: port is already allocated":                     inUse + ".",
		// 80 is the container's side here, and another binding's host port.
		"start: failed to bind host port for 0.0.0.0:8080:172.18.0.2:80/tcp: address already in use": inUse + " (8080).",
		"container sg-a: host port 8080 is also wanted by container sg-b":                            inUse + " (8080).",
	} {
		if got := takeContainerError(fromOutside(text), two, []string{"sg-a", "sg-b"}); got != want {
			t.Errorf("%q:\n got %q\nwant %q", text, got, want)
		}
	}
}

// What the agent copies to every container is about the assignment; what it
// gives to one is about that one; another's is neither.
func TestWhoseErrorItIs(t *testing.T) {
	s := subject{name: "sg-a", prior: "sg-old", image: "example.net/a:1"}
	for text, want := range map[string]string{
		"dependency cycle: sg-b -> sg-c -> sg-b":                                  assignmentFailed + "containers in it depend on each other in a circle.",
		"network sg-n must be recreated (subnet changed) but run rn-1 uses it; x": assignmentFailed + "a network in it has to be made again and is still in use. The change is applied once the network is free.",
		"volume sg-v: chown /srv/x: no space left on device":                      assignmentFailed + "the node's disk is full.",
		"list networks: context deadline exceeded":                                assignmentFailed + "Docker did not finish in time.",
		"context canceled":                                              assignmentFailed + "the agent stopped before it was done.",
		"start: no space left on device":                                "The node's disk is full.",
		"stop: context deadline exceeded":                               "Docker did not finish in time.",
		"container sg-a: start: no space left on device":                "The node's disk is full.",
		"container sg-old: start: no space left on device":              "The node's disk is full.",
		"container sg-b: start: no space left on device":                reasonOther,
		"container sg-b: host port 80 is also wanted by container sg-a": reasonOther,
		// A container that runs without its config, as the apply stopped
		// elsewhere: not applied yet, and why, worded as for any other.
		NotAppliedPrefix + "container sg-b: start: no space left on device": notAppliedYet + reasonOther,
		NotAppliedPrefix + "list networks: context deadline exceeded":       notAppliedYet + assignmentFailed + "Docker did not finish in time.",
		// The agent's words for an assignment it can't open (agent.go's
		// unopenedAssignment).
		"cannot open the sealed values of the assignment":                    assignmentFailed + "the node cannot open the secret values in it, which are sealed to another key.",
		NotAppliedPrefix + "cannot open the sealed values of the assignment": notAppliedYet + assignmentFailed + "the node cannot open the secret values in it, which are sealed to another key.",
	} {
		if got := takeContainerError(fromOutside(text), s, []string{"sg-a", "sg-b", "sg-n", "sg-v"}); got != want {
			t.Errorf("%q:\n got %q\nwant %q", text, got, want)
		}
	}
	// Every sentence about the assignment reads the same whatever else the
	// node holds: none speaks of another container, app or organisation.
	for _, r := range dockerReasons {
		if r.whole == nil {
			continue
		}
		text := strings.ToLower(r.whole(subject{}))
		if i := slices.IndexFunc([]string{"organisation", "another", "other app", "someone"}, func(w string) bool { return strings.Contains(text, w) }); i >= 0 && r.name != "sealed values" {
			t.Errorf("%s: %q tells of others on the node", r.name, text)
		}
	}
}

// The words that let findReason pass over a reason never change which one is
// found.
func TestReasonWordsChangeNothing(t *testing.T) {
	slow := func(plain string) (dockerReason, bool) {
		var best dockerReason
		one := false
		for _, r := range dockerReasons {
			if r.strength < best.strength || !r.match.MatchString(plain) || r.not != nil && r.not.MatchString(plain) {
				continue
			}
			one = r.strength > best.strength
			best = r
		}
		return best, one
	}
	var texts []string
	for _, r := range dockerReasons {
		if len(reasonWords(r.match)) == 0 {
			t.Errorf("%s: no word that a message must have: it is tried on every text", r.name)
		}
		for _, s := range reasonSamples[r.name] {
			texts = append(texts, s, strings.ToUpper(s), strings.ReplaceAll(strings.ReplaceAll(s, "s", "\u017f"), "k", "\u212a"), s[len(s)/2:], s[:len(s)/2])
		}
	}
	for i, n := 0, len(texts); i < n; i++ {
		texts = append(texts, texts[i]+"; "+texts[(i*7+3)%n])
	}
	for _, text := range texts {
		for _, plain := range []string{text, plainText(text, nil)} {
			got, ok := findReason(plain)
			want, wok := slow(plain)
			if got.name != want.name || ok != wok {
				t.Errorf("%.200q: %q %v, want %q %v", plain, got.name, ok, want.name, wok)
			}
			// Each reason by itself: a stronger one may hide it above.
			words := foldWords(plain)
			for _, r := range dockerReasons {
				if !hasWord(words, reasonWords(r.match)) && r.match.MatchString(plain) {
					t.Errorf("%.200q: %s is passed over, and fits", plain, r.name)
				}
			}
		}
	}
}

func TestReasonWords(t *testing.T) {
	for expr, want := range map[string][]string{
		`\bno space left\b`:         {"no space left"},
		`a+ (foo|bars) x?`:          {"foo", "bars"},
		`(foo|b?)`:                  nil,
		`x*[0-9]`:                   nil,
		`ab(longer word){2,}`:       {"longer word"},
		`short .* (much longer|xy)`: {"short "},
	} {
		if got := reasonWords(re(expr)); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", expr, got, want)
		}
	}
}
