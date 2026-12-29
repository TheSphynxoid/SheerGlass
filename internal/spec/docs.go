package spec

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// FieldDocs explains every field of sheerglass.yaml in one plain sentence
// for the app's owner, keyed by yaml path with * standing for a map key
// ("services.*.size", "resources.*.backup.schedule"). It returns a new map
// on each call.
func FieldDocs() map[string]string {
	return map[string]string{
		"version": "The version of the spec format this file is written for; 1 when left out. A server older than the version refuses the file and says so. A file that uses allow, tailnet_dns or routes says version: 2.",
		"name":    "The app's name; it is part of the names of its containers.",
		"source": "Where the spec comes from: \"file\" means it comes from the sheerglass.yaml in the app's repo, " +
			"\"dashboard-only\" means it is managed here, with no file in a repo.",

		"services":                               "The programs that make up the app, each run as its own container.",
		"services.*":                             "One service of the app.",
		"services.*.kind":                        "What sort of service this is; only \"service\" (a program that keeps running) exists today.",
		"services.*.image":                       "The ready-made container image this service runs, for example nginx:1.27; a service has either an image or a build.",
		"services.*.build":                       "Builds this service's image from your repo instead of using a ready-made one.",
		"services.*.build.context":               "The folder of your repo that the build can see, relative to the repo's root.",
		"services.*.build.dockerfile":            "The Dockerfile used to build the image; it is Dockerfile in the context folder unless you name another.",
		"services.*.build.dockerfile_inline":     "A Dockerfile written right in the spec, for builds that need no Dockerfile file in the repo.",
		"services.*.build.platforms":             "The processor types the image is built for; both linux/amd64 and linux/arm64 unless you narrow it.",
		"services.*.size":                        "How much processor and memory the service may use, by a size name from the Sizes settings (small unless you choose another).",
		"services.*.limits":                      "Replaces the processor or memory limit of the chosen size for this one service; set at least one of the two.",
		"services.*.limits.cpus":                 "The most processor power the service may use, in cores; 1.5 means a core and a half.",
		"services.*.limits.memory_mb":            "The most memory the service may use, in megabytes; if it needs more, the container is stopped (out of memory) and restarted.",
		"services.*.env":                         "Settings handed to the service as environment variables; values may point at a resource, like ${resources.db.url}.",
		"services.*.env.*":                       "One environment variable of the service and its value.",
		"services.*.secrets":                     "The names of the secrets the service receives as environment variables; their values are kept encrypted and are never shown here.",
		"services.*.mounts":                      "Where the app's volumes appear inside the service, by folder path.",
		"services.*.mounts.*":                    "The volume resource that is mounted at this folder.",
		"services.*.expose":                      "Makes the service reachable from the internet on a domain.",
		"services.*.expose.port":                 "The port the service listens on inside its container; traffic from the domain is sent there.",
		"services.*.expose.domain":               "The public address of the service; one domain can serve only one service.",
		"services.*.expose.log_paths":            "Whether the addresses visitors request are kept in the access log; they are left out unless you turn this on.",
		"services.*.expose.allow":                "Who may reach the service: a request is let in when any entry lets it in, and refused with 403 before it reaches the service otherwise. Leave it out to let everybody in; it needs a domain and version: 2.",
		"services.*.expose.allow.*":              allowEntryDoc,
		"services.*.expose.allow.*.ips":          allowIPsDoc,
		"services.*.expose.allow.*.token":        allowTokenDoc,
		"services.*.expose.allow.*.header":       allowHeaderDoc,
		"services.*.expose.allow.*.tailnet":      allowTailnetDoc,
		"services.*.expose.allow.*.tailnet_tags": allowTailnetTagsDoc,
		"services.*.expose.tailnet_dns": "How devices on the box's tailnet find the domain. Left out, the tailnet's own DNS settings (split DNS) " +
			"point the domain at the box's tailnet address. public writes that address in public DNS as well, so that it needs no tailnet DNS; " +
			"it is only for a service every entry of whose allow holds tailnet, as others could not reach that address. It needs version: 2.",
		"services.*.health":             "How to tell whether the service is working; until its check passes the service is not counted as healthy.",
		"services.*.health.cmd":         "A command run inside the container to check it; the service is healthy when the command succeeds. Use this or a path, not both.",
		"services.*.health.path":        "A web page path, like /healthz, that is requested to check the service; it is healthy when the page answers successfully. Use this or a command, not both.",
		"services.*.health.port":        "The port the path is requested on; the exposed port when you leave it out.",
		"services.*.health.interval":    "How long to wait between checks, like 30s.",
		"services.*.health.timeout":     "How long one check may take before it counts as failed, like 5s.",
		"services.*.health.retries":     "How many checks in a row must fail before the service is called unhealthy.",
		"services.*.depends_on":         "The services that are started before this one.",
		"services.*.placement":          "Which machine the service runs on; by default any machine will do.",
		"services.*.placement.node":     "Runs the service on the machine with this name.",
		"services.*.placement.arch":     "Runs the service on a machine with this processor type, amd64 or arm64.",
		"services.*.placement.needs":    "Hardware the machine must have, for example gpu.",
		"services.*.placement.location": "Runs the service on a machine in this place, datacenter or home.",
		"services.*.network":            "The private network the service joins; the app's default network unless you name another.",
		"services.*.update":             "How a new version replaces the running one: start-first starts the new container and waits for its health check before the old one stops (the default for a service with a health check); stop-first stops the old one first, for a program that must never run twice at once.",
		"services.*.stop_grace":         "How long a stopping container may finish what it is doing before it is killed, like 30s (the default); at most 10m.",

		"resources":                   "The data the app keeps: databases and volumes, which are backed up for you.",
		"resources.*":                 "One database or volume of the app.",
		"resources.*.postgres":        "Makes this resource a PostgreSQL database of the given version, like 17.",
		"resources.*.volume":          "Makes this resource a folder of files that survives restarts and new deploys.",
		"resources.*.volume.size":     "The most the volume may hold, like 20GB; it grows as needed when left empty.",
		"resources.*.volume.owner":    "The user and group, as uid:gid, that own the files in the volume.",
		"resources.*.backup":          "How this resource is backed up.",
		"resources.*.backup.schedule": "When the backup runs, as a cron expression in the box's local time; the default 0 3 * * * is every night at 3 AM.",
		"resources.*.backup.off":      "Turns the backups of this resource off.",
		"resources.*.backup.offbox":   "The name of a backup target away from this machine that the backups are also copied to.",

		"jobs":                     "Commands that run on a schedule, each in a fresh container made from one of the app's services.",
		"jobs.*":                   "One scheduled job.",
		"jobs.*.service":           "The service whose image, volumes, networks and settings the job runs with.",
		"jobs.*.command":           "The command and its arguments as a list; it is run as is, not through a shell.",
		"jobs.*.schedule":          "When the job runs, as a five-field cron expression like 0 4 * * *, in the job's timezone.",
		"jobs.*.timezone":          "The timezone the schedule is read in, like Europe/Paris; UTC unless you name another.",
		"jobs.*.timeout":           "How long one run may take before it is stopped, like 30m; 1h unless you choose another, 24h at most.",
		"jobs.*.concurrency":       "What happens when a run is due while the last is still going: forbid skips the new one (the default), replace stops the old one, allow runs both.",
		"jobs.*.starting_deadline": "How late a run missed during downtime may still start, like 1h; a run missed by longer is dropped.",
		"jobs.*.secrets":           "The names of extra secrets the job receives as environment variables, besides the service's own; their values are never shown.",
		"jobs.*.env.*":             "One extra environment variable of the job and its value.",
		"jobs.*.env":               "Extra environment variables for the job, besides the service's own. Values are used as written, never interpolated: a value with ${ is refused (use secrets: or the service's env), and so is a name that is also one of the job's or the service's secrets.",

		"routes":                        "Domains sent to a port of the machine that receives the app's traffic, for a program SheerGlass does not run; only an operator deploys them, in the default organisation (version: 2).",
		"routes.*":                      "One route: a domain, a port and who may reach it.",
		"routes.*.domain":               "The public address of the route; it can't be a service's domain or another route's.",
		"routes.*.port":                 "The port on the machine that receives the app's traffic that requests are sent to, 1 to 65535; never a container, the machine's loopback or another machine.",
		"routes.*.allow":                "Who may reach the route, as a service's expose.allow; leave it out to let everybody in.",
		"routes.*.allow.*":              allowEntryDoc,
		"routes.*.allow.*.ips":          allowIPsDoc,
		"routes.*.allow.*.token":        allowTokenDoc,
		"routes.*.allow.*.header":       allowHeaderDoc,
		"routes.*.allow.*.tailnet":      allowTailnetDoc,
		"routes.*.allow.*.tailnet_tags": allowTailnetTagsDoc,

		"networks":               "Private networks that services use to talk to each other.",
		"networks.*":             "One private network.",
		"networks.*.ipv4_subnet": "The range of IPv4 addresses the network hands out, like 172.28.0.0/24: a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), a /16 or narrower, that no address, route or other network of the node overlaps.",
		"networks.*.ipv6_subnet": "The range of IPv6 addresses the network hands out: a private range (fc00::/7, not Tailscale's fd7a:115c:a1e0::/48), a /48 or narrower, that no address, route or other network of the node overlaps.",
	}
}

// The sentences of an allow entry, the same for a service and a route.
const (
	allowEntryDoc   = "One entry of who may reach it: a request is let in when every condition of the entry holds."
	allowIPsDoc     = "Address ranges the request must come from, like 203.0.113.0/24 or 2001:db8::/48, written without host bits; at most 64 over the whole list. 0.0.0.0/0 and ::/0 are refused: leave allow out for everybody."
	allowTokenDoc   = "The name of a secret of the app, at least 32 bytes long, that the request must carry; its value is never shown here. At most 8 tokens over the whole list."
	allowTailnetDoc = "true: the request must come from a device of the box's own tailnet, through the box's tailnet node, never through the internet. " +
		"The entry's ips are then matched against the device's tailnet address. A device of another tailnet (one the box's node is shared to, " +
		"or that shared itself in) is always refused, whatever its tags. A tagged device of the box's own tailnet (a server, not a person's) " +
		"is refused unless tailnet_tags names one of its tags, and with tailnet_tags a person's untagged device is refused. Only the default organisation's apps may hold it. Write true or leave it out: false is refused."
	allowTailnetTagsDoc = "Tags of the box's own tailnet, like tag:ci: the entry lets in only the devices tagged with one of them, not a person's untagged device " +
		"(give another entry of tailnet alone for those); never a device of another tailnet. Needs tailnet. At most 16."
	allowHeaderDoc      = "The header the token comes in, like X-Gate. Left out, the request sends Authorization: Bearer <token> (Bearer in any case, one space, then the token); a header named here holds the token as its whole value, with no scheme, and Authorization itself can't be named. A request that sends the header twice is refused, and the header is removed before the request reaches the service, in every spelling an app server may read as it (each hyphen written - or _), so it holds at most 6 hyphens."
)

// FieldValue is one set value of an app spec: Path is where it is, with
// the real names ("services.api.size"), Key is the same path with * for
// every map key, the key of FieldDocs.
type FieldValue struct {
	Path, Key, Value string
}

// Fields lists the values a has set, in spec order: struct fields in
// declaration order, map entries by name. A list is one value, joined by
// ", "; fields left empty and unset sections are not listed.
func Fields(a *App) []FieldValue {
	var out []FieldValue
	walkFields(reflect.ValueOf(a).Elem(), "", "", &out)
	return out
}

func joinPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func walkFields(v reflect.Value, path, key string, out *[]FieldValue) {
	switch v.Kind() {
	case reflect.Ptr:
		if !v.IsNil() {
			walkFields(v.Elem(), path, key, out)
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]
			if tag == "" || tag == "-" {
				continue
			}
			walkFields(v.Field(i), joinPath(path, tag), joinPath(key, tag), out)
		}
	case reflect.Map:
		names := make([]string, 0, v.Len())
		for _, k := range v.MapKeys() {
			names = append(names, k.String())
		}
		sort.Strings(names)
		for _, n := range names {
			walkFields(v.MapIndex(reflect.ValueOf(n).Convert(v.Type().Key())), joinPath(path, n), joinPath(key, "*"), out)
		}
	case reflect.Slice:
		if v.Len() == 0 {
			return
		}
		parts := make([]string, v.Len())
		for i := range parts {
			parts[i] = fmt.Sprint(v.Index(i).Interface())
		}
		// An entry of a list of structs (allow) writes commas of its own.
		sep := ", "
		if v.Type().Elem().Kind() == reflect.Struct {
			sep = "; "
		}
		*out = append(*out, FieldValue{Path: path, Key: key, Value: strings.Join(parts, sep)})
	default:
		if v.IsZero() {
			return
		}
		*out = append(*out, FieldValue{Path: path, Key: key, Value: fmt.Sprint(v.Interface())})
	}
}
