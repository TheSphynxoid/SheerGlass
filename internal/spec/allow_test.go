package spec

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func readAllowSpec(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/allow.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The design's example parses, validates, and comes back the same through
// YAML; Fields lists each entry by its conditions, a token by its name.
func TestAllowParses(t *testing.T) {
	a := mustParse(t, string(readAllowSpec(t)))
	if err := a.Validate(sizes); err != nil {
		t.Fatalf("validate: %v", err)
	}
	want := []AllowEntry{
		{IPs: []string{"203.0.113.10/32", "2001:db8::/48"}},
		{IPs: []string{"198.51.100.0/24"}, Token: "ADMIN_GATE"},
		{Token: "PARTNER_GATE", Header: "X-Gate"},
	}
	if got := a.Services["admin"].Expose.Allow; !reflect.DeepEqual(got, want) {
		t.Errorf("admin allow = %+v, want %+v", got, want)
	}
	if a.Services["web"].Expose.Allow != nil {
		t.Errorf("web has no allow, got %+v", a.Services["web"].Expose.Allow)
	}

	out, err := yaml.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse(out)
	if err != nil {
		t.Fatalf("parse what was written back: %v\n%s", err, out)
	}
	if err := b.Validate(sizes); err != nil {
		t.Fatalf("validate what was written back: %v", err)
	}
	// What YAML writes of the other keys (an empty map for none) is no
	// concern here: the lists and the routes come back as they were.
	for sn, s := range a.Services {
		if got := b.Services[sn].Expose; !reflect.DeepEqual(got, s.Expose) {
			t.Errorf("%s: expose %+v came back as %+v", sn, s.Expose, got)
		}
	}
	if !reflect.DeepEqual(a.Routes, b.Routes) || b.Version != 2 {
		t.Errorf("routes %+v came back as %+v (version %d)", a.Routes, b.Routes, b.Version)
	}
	// A spec of version 1 written back holds no key of version 2.
	g := mustParse(t, "name: x\nservices:\n  web:\n    image: a\n    expose: {port: 80, domain: web.example.net}\n")
	if out, err := yaml.Marshal(g); err != nil || strings.Contains(string(out), "allow") || strings.Contains(string(out), "routes") {
		t.Errorf("a version 1 spec written back: %v\n%s", err, out)
	}

	docs := FieldDocs()
	got := map[string]FieldValue{}
	for _, f := range Fields(a) {
		got[f.Path] = f
		if docs[f.Key] == "" {
			t.Errorf("%s: key %q has no explanation", f.Path, f.Key)
		}
	}
	for path, value := range map[string]string{
		"services.admin.expose.allow": "ips=203.0.113.10/32+2001:db8::/48; ips=198.51.100.0/24,token=ADMIN_GATE; token=PARTNER_GATE,header=X-Gate",
		"routes.backoffice.domain":    "backoffice.example.net",
		"routes.backoffice.port":      "9100",
		"routes.backoffice.allow":     "ips=203.0.113.10/32; token=ADMIN_GATE",
	} {
		if f, ok := got[path]; !ok || f.Value != value {
			t.Errorf("%s = %+v (found %v), want %q", path, f, ok, value)
		}
	}
}

// A spec that uses allow without version: 2 is refused, saying so: an
// older server would name the version it lacks only when the file says it.
func TestAllowNeedsVersion2(t *testing.T) {
	src := string(readAllowSpec(t))
	for what, y := range map[string]string{
		"no version": strings.Replace(src, "version: 2\n", "", 1),
		"version 1":  strings.Replace(src, "version: 2\n", "version: 1\n", 1),
	} {
		a := mustParse(t, y)
		err := a.Validate(sizes)
		if err == nil {
			t.Errorf("%s: validates", what)
			continue
		}
		for _, want := range []string{
			"services.admin.expose.allow needs `version: 2` at the top of the file, so that an older server names the version it lacks",
			"routes needs `version: 2` at the top of the file",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v\nwant %q", what, err, want)
			}
		}
	}
}

// A spec of version 1 without the new keys validates as before.
func TestOlderSpecStillValid(t *testing.T) {
	b, err := os.ReadFile("testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, y := range []string{string(b), "version: 1\n" + string(b)} {
		a := mustParse(t, y)
		if err := a.Validate(sizes); err != nil {
			t.Errorf("validate: %v", err)
		}
		if a.Routes != nil || len(a.GateSecrets()) != 0 {
			t.Errorf("routes %v, gate secrets %v", a.Routes, a.GateSecrets())
		}
	}
}

// allowSpec is a version 2 spec whose service web is exposed with the
// given allow (YAML), "" leaving the value out.
func allowSpec(allow string) string {
	return "version: 2\nname: x\nservices:\n  web:\n    image: a\n    expose:\n      port: 80\n      domain: web.example.net\n      allow: " + allow + "\n"
}

// A header with six hyphens or fewer is taken, Telegram's webhook header
// among them: it carries the secret token as its whole value.
func TestTokenHeaderOfSixHyphens(t *testing.T) {
	for _, h := range []string{"X-Telegram-Bot-Api-Secret-Token", "A-B-C-D-E-F-G"} {
		src := allowSpec("[{token: GATE, header: " + h + "}]")
		a, err := Parse([]byte(src))
		if err == nil {
			err = a.Validate(sizes)
		}
		if err != nil {
			t.Errorf("%s: %v", h, err)
		}
		if errs := checkYAML(t, src); len(errs) > 0 {
			t.Errorf("%s: the schema refuses it: %v", h, errs)
		}
		if _, err := ParseAllowEntry("token=GATE,header=" + h); err != nil {
			t.Errorf("%s: ParseAllowEntry: %v", h, err)
		}
	}
}

// routeSpec is a version 2 spec with a service on web.example.net and the
// given routes (YAML, indented under routes:).
func routeSpec(routes string) string {
	return "version: 2\nname: x\nservices:\n  web:\n    image: a\n    expose: {port: 80, domain: web.example.net}\nroutes:\n" + routes
}

type refusal struct {
	name  string
	y     string // the spec
	place string // where Validate says the problem is
	want  string // the rule's sentence
	entry string // the same entry as `access set` takes it; "" for a rule over the whole list
}

func prefixes(n int, sep string) string {
	p := make([]string, n)
	for i := range p {
		p[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	return strings.Join(p, sep)
}

var allowRefusals = []refusal{
	{name: "allow without version", y: strings.Replace(allowSpec("[{ips: [10.0.0.0/8]}]"), "version: 2\n", "", 1),
		place: "services.web.expose.allow", want: "needs `version: 2` at the top of the file, so that an older server names the version it lacks"},
	{name: "routes without version", y: strings.Replace(routeSpec("  back: {domain: back.example.net, port: 9100}\n"), "version: 2\n", "version: 1\n", 1),
		place: "routes", want: "needs `version: 2` at the top of the file, so that an older server names the version it lacks"},
	{name: "no domain", y: "version: 2\nname: x\nservices:\n  web:\n    image: a\n    expose: {port: 80, allow: [{ips: [10.0.0.0/8]}]}\n",
		place: "services.web.expose.allow", want: "needs expose.domain"},
	{name: "empty list", y: allowSpec("[]"), place: "services.web.expose.allow", want: "is empty: leave allow out for everybody"},
	{name: "null list", y: allowSpec(""), place: "services.web.expose.allow", want: "is empty: leave allow out for everybody"},
	{name: "tilde list", y: allowSpec("~"), place: "services.web.expose.allow", want: "is empty: leave allow out for everybody"},
	{name: "no condition", y: allowSpec("[{}]"), place: "services.web.expose.allow[0]", want: "holds no condition", entry: ""},
	{name: "empty ips", y: allowSpec("[{ips: []}]"), place: "services.web.expose.allow[0].ips", want: "is empty: an entry holds only the conditions it names"},
	{name: "empty ips beside a token", y: allowSpec("[{token: GATE, ips: []}]"), place: "services.web.expose.allow[0].ips", want: "is empty: an entry holds only the conditions it names"},
	{name: "null ips beside a token", y: allowSpec("[{token: GATE, ips: }]"), place: "services.web.expose.allow[0].ips", want: "is empty: an entry holds only the conditions it names"},
	{name: "tilde ips beside a token", y: allowSpec("[{token: GATE, ips: ~}]"), place: "services.web.expose.allow[0].ips", want: "is empty: an entry holds only the conditions it names"},
	{name: "null range", y: allowSpec("[{token: GATE, ips: [~]}]"), place: "services.web.expose.allow[0].ips", want: "holds an empty range"},
	{name: "null range beside one", y: allowSpec("[{ips: [10.0.0.0/8, ~]}]"), place: "services.web.expose.allow[0].ips", want: "holds an empty range"},
	{name: "null token beside ips", y: allowSpec("[{ips: [203.0.113.0/24], token: }]"), place: "services.web.expose.allow[0].token", want: "is empty: an entry holds only the conditions it names"},
	{name: "empty token beside ips", y: allowSpec(`[{ips: [203.0.113.0/24], token: ""}]`), place: "services.web.expose.allow[0].token", want: "is empty: an entry holds only the conditions it names"},
	{name: "tilde token beside ips", y: allowSpec("[{ips: [203.0.113.0/24], token: ~}]"), place: "services.web.expose.allow[0].token", want: "is empty: an entry holds only the conditions it names"},
	{name: "empty header", y: allowSpec(`[{token: GATE, header: ""}]`), place: "services.web.expose.allow[0].header", want: "is empty: an entry holds only the conditions it names"},
	{name: "null header", y: allowSpec("[{token: GATE, header: }]"), place: "services.web.expose.allow[0].header", want: "is empty: an entry holds only the conditions it names"},
	{name: "null entry", y: allowSpec("[{ips: [10.0.0.0/8]}, ~]"), place: "services.web.expose.allow[1]", want: "is empty: write its conditions or remove it"},
	{name: "null entry alone", y: allowSpec("[~]"), place: "services.web.expose.allow[0]", want: "is empty: write its conditions or remove it"},
	{name: "seven hyphens", y: allowSpec("[{token: GATE, header: X-A-B-C-D-E-F-G}]"), place: "services.web.expose.allow[0].header",
		want: "at most 6 hyphens", entry: "token=GATE,header=X-A-B-C-D-E-F-G"},
	{name: "authorization header", y: allowSpec("[{token: GATE, header: authorization}]"), place: "services.web.expose.allow[0].header",
		want: "leave header out for Authorization: Bearer", entry: "token=GATE,header=authorization"},
	{name: "an address", y: allowSpec("[{ips: [10.0.0.1]}]"), place: "services.web.expose.allow[0].ips", want: `"10.0.0.1" is not an address range: write 10.0.0.1/32 for that one address`, entry: "ips=10.0.0.1"},
	{name: "a v6 address", y: allowSpec(`[{ips: ["2001:db8::1"]}]`), place: "services.web.expose.allow[0].ips", want: `"2001:db8::1" is not an address range: write 2001:db8::1/128 for that one address`, entry: "ips=2001:db8::1"},
	{name: "a word", y: allowSpec("[{ips: [office]}]"), place: "services.web.expose.allow[0].ips", want: `"office" is not an address range`, entry: "ips=office"},
	{name: "a zone", y: allowSpec(`[{ips: ["fe80::%eth0/64"]}]`), place: "services.web.expose.allow[0].ips", want: "is not an address range", entry: "ips=fe80::%eth0/64"},
	{name: "host bits", y: allowSpec("[{ips: [10.0.0.1/8]}]"), place: "services.web.expose.allow[0].ips", want: "10.0.0.1/8 has host bits set: write 10.0.0.1/32 for that one address, or 10.0.0.0/8 for the whole range (SheerGlass doesn't guess which)", entry: "ips=10.0.0.1/8"},
	{name: "v6 host bits", y: allowSpec(`[{ips: ["2001:db8::1/32"]}]`), place: "services.web.expose.allow[0].ips", want: "2001:db8::1/32 has host bits set: write 2001:db8::1/128 for that one address, or 2001:db8::/32 for the whole range", entry: "ips=2001:db8::1/32"},
	{name: "long v6 host bits", y: allowSpec(`[{ips: ["2001:db8:1234:5678:9abc:def0:1234:5678/64"]}]`), place: "services.web.expose.allow[0].ips",
		want: "write 2001:db8:1234:5678:9abc:def0:1234:5678/128 for that one address, or 2001:db8:1234:5678::/64 for the whole range (SheerGlass doesn't guess which)", entry: "ips=2001:db8:1234:5678:9abc:def0:1234:5678/64"},
	{name: "not canonical", y: allowSpec(`[{ips: ["2001:DB8::/32"]}]`), place: "services.web.expose.allow[0].ips", want: "2001:DB8::/32 is not written as SheerGlass writes it: write 2001:db8::/32", entry: "ips=2001:DB8::/32"},
	{name: "v6 long form", y: allowSpec(`[{ips: ["2001:db8:0:0:0:0:0:0/32"]}]`), place: "services.web.expose.allow[0].ips", want: "write 2001:db8::/32", entry: "ips=2001:db8:0:0:0:0:0:0/32"},
	{name: "every v4", y: allowSpec("[{ips: [0.0.0.0/0]}]"), place: "services.web.expose.allow[0].ips", want: "0.0.0.0/0 is every address: leave allow out for everybody", entry: "ips=0.0.0.0/0"},
	{name: "every v6", y: allowSpec(`[{ips: ["::/0"]}]`), place: "services.web.expose.allow[0].ips", want: "::/0 is every address: leave allow out for everybody", entry: "ips=::/0"},
	{name: "mapped", y: allowSpec(`[{ips: ["::ffff:203.0.113.0/120"]}]`), place: "services.web.expose.allow[0].ips", want: "is an IPv4 range written as IPv6: write the IPv4 range, 203.0.113.0/24", entry: "ips=::ffff:203.0.113.0/120"},
	{name: "twice", y: allowSpec("[{ips: [10.0.0.0/8, 192.168.0.0/16, 10.0.0.0/8]}]"), place: "services.web.expose.allow[0].ips", want: "10.0.0.0/8 is given twice", entry: "ips=10.0.0.0/8+192.168.0.0/16+10.0.0.0/8"},
	{name: "too many ranges", y: allowSpec("[{ips: [" + prefixes(40, ", ") + "]}, {ips: [" + prefixes(25, ", ") + "], token: GATE}]"),
		place: "services.web.expose.allow", want: "holds 65 address ranges; at most 64"},
	{name: "too many ranges in one entry", y: allowSpec("[{ips: [" + prefixes(65, ", ") + "]}]"),
		place: "services.web.expose.allow", want: "holds 65 address ranges; at most 64", entry: "ips=" + prefixes(65, "+")},
	{name: "token name", y: allowSpec("[{token: gate}]"), place: "services.web.expose.allow[0].token", want: "is not a secret's name: a name like ADMIN_GATE", entry: "token=gate"},
	{name: "too many tokens", y: allowSpec("[{token: A1}, {token: A2}, {token: A3}, {token: A4}, {token: A5}, {token: A6}, {token: A7}, {token: A8}, {token: A9}]"),
		place: "services.web.expose.allow", want: "holds 9 token conditions; at most 8"},
	{name: "header without token", y: allowSpec("[{ips: [10.0.0.0/8], header: X-Gate}]"), place: "services.web.expose.allow[0].header", want: "needs a token", entry: "ips=10.0.0.0/8,header=X-Gate"},
	{name: "header alone", y: allowSpec("[{header: X-Gate}]"), place: "services.web.expose.allow[0].header", want: "needs a token", entry: "header=X-Gate"},
	{name: "header with underscore", y: allowSpec("[{token: GATE, header: X_Gate}]"), place: "services.web.expose.allow[0].header", want: "must be letters, digits and hyphens", entry: "token=GATE,header=X_Gate"},
	{name: "header with space", y: allowSpec(`[{token: GATE, header: "X Gate"}]`), place: "services.web.expose.allow[0].header", want: "must be letters, digits and hyphens", entry: "token=GATE,header=X Gate"},
	{name: "header too long", y: allowSpec("[{token: GATE, header: X" + strings.Repeat("a", 64) + "}]"), place: "services.web.expose.allow[0].header", want: "1 to 64 of them", entry: "token=GATE,header=X" + strings.Repeat("a", 64)},
}

func init() {
	for _, h := range []string{"host", "Cookie", "content-length", "Content-Type", "connection", "Transfer-Encoding", "upgrade", "TE", "trailer",
		"Proxy-Authorization", "proxy-anything", "Forwarded", "x-forwarded-for", "X-Forwarded-Anything", "X-Real-IP", "true-client-ip",
		"X-Client-IP", "CF-Connecting-IP", "cf-anything", "Sg-Route", "SG-TOKEN-0"} {
		allowRefusals = append(allowRefusals, refusal{name: "reserved header " + h,
			y:     allowSpec("[{token: GATE, header: " + h + "}]"),
			place: "services.web.expose.allow[0].header", want: fmt.Sprintf("%q is a header the edge sets or reads itself", h),
			entry: "token=GATE,header=" + h})
	}
}

var routeRefusals = []refusal{
	{name: "name form", y: routeSpec("  Back: {domain: back.example.net, port: 9100}\n"), place: "routes", want: `name "Back" must match`},
	{name: "platform name", y: routeSpec("  sg-back: {domain: back.example.net, port: 9100}\n"), place: "routes", want: `name "sg-back": a name beginning with "sg-" is SheerGlass's own`},
	{name: "no domain", y: routeSpec("  back: {port: 9100}\n"), place: "routes.back", want: "needs a domain"},
	{name: "wildcard domain", y: routeSpec("  back: {domain: \"*.example.net\", port: 9100}\n"), place: "routes.back.domain", want: "is not a host name"},
	{name: "placeholder domain", y: routeSpec("  back: {domain: \"{x}.example.net\", port: 9100}\n"), place: "routes.back.domain", want: "is not a host name"},
	{name: "a service's domain", y: routeSpec("  back: {domain: WEB.example.net., port: 9100}\n"), place: "routes.back.domain",
		want: `"WEB.example.net." is the domain of service "web" already`},
	{name: "another route's domain", y: routeSpec("  a: {domain: back.example.net, port: 9100}\n  b: {domain: Back.Example.net, port: 9101}\n"), place: "routes.b.domain",
		want: `"Back.Example.net" is the domain of route "a" already`},
	{name: "no port", y: routeSpec("  back: {domain: back.example.net}\n"), place: "routes.back.port", want: "0 is not a port: a port of the ingress node's host, 1 to 65535"},
	{name: "port too high", y: routeSpec("  back: {domain: back.example.net, port: 65536}\n"), place: "routes.back.port", want: "65536 is not a port"},
	{name: "negative port", y: routeSpec("  back: {domain: back.example.net, port: -1}\n"), place: "routes.back.port", want: "-1 is not a port"},
	{name: "allow everybody", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{ips: [0.0.0.0/0]}]}\n"), place: "routes.back.allow[0].ips", want: "is every address"},
	{name: "allow empty", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: []}\n"), place: "routes.back.allow", want: "is empty: leave allow out for everybody"},
	{name: "allow null", y: routeSpec("  back:\n    domain: back.example.net\n    port: 9100\n    allow:\n"), place: "routes.back.allow", want: "is empty"},
	{name: "allow no condition", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{}]}\n"), place: "routes.back.allow[0]", want: "holds no condition"},
	{name: "allow header without token", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{header: X-Gate}]}\n"), place: "routes.back.allow[0].header", want: "needs a token"},
	{name: "allow empty token", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{ips: [10.0.0.0/8], token: \"\"}]}\n"),
		place: "routes.back.allow[0].token", want: "is empty: an entry holds only the conditions it names"},
	{name: "allow null entry", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{ips: [10.0.0.0/8]}, ~]}\n"),
		place: "routes.back.allow[1]", want: "is empty: write its conditions or remove it"},
	{name: "allow tokens", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{token: A1}, {token: A2}, {token: A3}, {token: A4}, {token: A5}, {token: A6}, {token: A7}, {token: A8}, {token: A9}]}\n"),
		place: "routes.back.allow", want: "holds 9 token conditions; at most 8"},
}

func checkRefusals(t *testing.T, cases []refusal) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := Parse([]byte(c.y))
			if err == nil {
				err = a.Validate(sizes)
			}
			if err == nil {
				t.Fatal("validates")
			}
			if !strings.Contains(err.Error(), c.place) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v\nwant %q at %q", err, c.want, c.place)
			}
		})
	}
}

func TestAllowRefusals(t *testing.T) { checkRefusals(t, allowRefusals) }

func TestRoutesRefusals(t *testing.T) { checkRefusals(t, routeRefusals) }

func TestRoutesParse(t *testing.T) {
	a := mustParse(t, string(readAllowSpec(t)))
	want := map[string]HostRoute{"backoffice": {Domain: "backoffice.example.net", Port: 9100,
		Allow: []AllowEntry{{IPs: []string{"203.0.113.10/32"}}, {Token: "ADMIN_GATE"}}}}
	if !reflect.DeepEqual(a.Routes, want) {
		t.Errorf("routes = %+v, want %+v", a.Routes, want)
	}
	// A route without a list is open to everybody, as a service is.
	open := mustParse(t, routeSpec("  back: {domain: back.example.net, port: 9100}\n  other: {domain: other.example.net, port: 9101}\n"))
	if err := open.Validate(sizes); err != nil {
		t.Errorf("open routes: %v", err)
	}
	if open.Routes["back"].Allow != nil {
		t.Errorf("open route allow = %+v", open.Routes["back"].Allow)
	}
}

// A route reaches a port of the ingress node's host and nothing else: no
// key names loopback, a container or another node.
func TestRouteHasNoHostKey(t *testing.T) {
	for _, key := range []string{"host: 127.0.0.1", "address: 10.0.0.2", "service: web", "node: other"} {
		y := routeSpec("  back:\n    domain: back.example.net\n    port: 9100\n    " + key + "\n")
		k, _, _ := strings.Cut(key, ":")
		_, err := Parse([]byte(y))
		if err == nil || !strings.Contains(err.Error(), "field "+k+" not found") {
			t.Errorf("%s: %v", key, err)
		}
	}
}

var validEntries = []AllowEntry{
	{IPs: []string{"10.0.0.0/8"}},
	{IPs: []string{"203.0.113.10/32", "2001:db8::/48"}},
	{IPs: []string{"198.51.100.0/24"}, Token: "ADMIN_GATE"},
	{Token: "GATE"},
	{Token: "PARTNER_GATE", Header: "X-Gate"},
	{Token: "GATE", Header: "x-api-key"},
	{IPs: []string{"192.0.2.0/24"}, Token: "GATE", Header: "Authorization-2"},
	{IPs: []string{"::1/128"}},
}

// ParseAllowEntry reads what String writes, and refuses every entry that
// Validate refuses, with the rule's own sentence.
func TestParseAllowEntryRoundTrips(t *testing.T) {
	for _, e := range validEntries {
		got, err := ParseAllowEntry(e.String())
		if err != nil || !reflect.DeepEqual(got, e) {
			t.Errorf("ParseAllowEntry(%q) = %+v, %v; want %+v", e.String(), got, err, e)
		}
		a := mustParse(t, allowSpec("[]"))
		a.Services["web"].Expose.Allow = []AllowEntry{e}
		if err := a.Validate(sizes); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	for e, want := range map[string]string{
		"ips=203.0.113.10/32+2001:db8::/48":            "ips=203.0.113.10/32+2001:db8::/48",
		"token=PARTNER_GATE,header=X-Gate":             "token=PARTNER_GATE,header=X-Gate",
		"header=X-Gate,token=GATE,ips=10.0.0.0/8":      "ips=10.0.0.0/8,token=GATE,header=X-Gate",
		" ips = 10.0.0.0/8 + 192.168.0.0/16 , token=A": "ips=10.0.0.0/8+192.168.0.0/16,token=A",
	} {
		got, err := ParseAllowEntry(e)
		if err != nil || got.String() != want {
			t.Errorf("ParseAllowEntry(%q) = %q, %v; want %q", e, got.String(), err, want)
		}
	}
	n := 0
	for _, c := range slices.Concat(allowRefusals, routeRefusals) {
		if c.entry == "" && c.name != "no condition" {
			continue
		}
		n++
		if _, err := ParseAllowEntry(c.entry); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: ParseAllowEntry(%.80q) = %v, want %q", c.name, c.entry, err, c.want)
		}
	}
	if n < 20 {
		t.Errorf("only %d refusals have an entry", n)
	}
	for e, want := range map[string]string{
		"ips":                        "part 1 is not condition=value",
		"ips=":                       "ips= names nothing",
		"token=A,token=B":            "token is given twice",
		"ips=10.0.0.0/8,":            "part 2 is not condition=value",
		"port=80":                    "names an unknown condition",
		"ips=10.0.0.0/8++10.0.0.0/9": `"" is not an address range`,
	} {
		if _, err := ParseAllowEntry(e); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseAllowEntry(%q) = %v, want %q", e, err, want)
		}
	}
}

// An IPv4 client may reach the edge as ::ffff:a.b.c.d: a range written in
// that form is refused, never matched against either form.
func TestMappedIPv6Refused(t *testing.T) {
	for p, v4 := range map[string]string{
		"::ffff:10.0.0.0/104":     "10.0.0.0/8",
		"::ffff:a00:0/104":        "10.0.0.0/8",
		"::ffff:0.0.0.0/96":       "",
		"::ffff:203.0.113.10/128": "203.0.113.10/32",
		"::ffff:0:0/80":           "",
		"::ffff:198.51.100.0/120": "198.51.100.0/24",
		"::FFFF:198.51.100.0/120": "198.51.100.0/24",
	} {
		want := "is an IPv4 range written as IPv6: write the IPv4 range"
		if v4 != "" {
			want += ", " + v4
		}
		_, err := ParseAllowEntry("ips=" + p)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", p, err, want)
		}
	}
	// With host bits, as for plain IPv4: the one address as well as the
	// range, never the wider one alone.
	want := "write 198.51.100.10/32 for that one address, or 198.51.100.0/24 for the whole range"
	if _, err := ParseAllowEntry("ips=::ffff:198.51.100.10/120"); err == nil ||
		!strings.Contains(err.Error(), "is an IPv4 range written as IPv6") || !strings.Contains(err.Error(), want) {
		t.Errorf("a mapped range with host bits: %v, want %q", err, want)
	}
	for _, p := range []string{"2001:db8::/32", "fd7a:115c:a1e0::/48", "64:ff9b::/96"} {
		if _, err := ParseAllowEntry("ips=" + p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestAllowEntryKinds(t *testing.T) {
	for _, c := range []struct {
		e    AllowEntry
		want []string
	}{
		{AllowEntry{IPs: []string{"10.0.0.0/8"}}, []string{"ips"}},
		{AllowEntry{Token: "GATE", Header: "X-Gate"}, []string{"token"}},
		{AllowEntry{Token: "GATE", IPs: []string{"10.0.0.0/8"}}, []string{"ips", "token"}},
		{AllowEntry{}, nil},
	} {
		if got := c.e.Kinds(); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.e, got, c.want)
		}
	}
}

func TestCanonicalHeader(t *testing.T) {
	for in, want := range map[string]string{"": "", "x-gate": "X-Gate", "X-API-KEY": "X-Api-Key", "te": "Te", "x-real-ip": "X-Real-Ip"} {
		if got := CanonicalHeader(in); got != want {
			t.Errorf("CanonicalHeader(%q) = %q, want %q", in, got, want)
		}
	}
}

// GateSecrets names each secret a list asks for and where.
func TestGateSecrets(t *testing.T) {
	a := mustParse(t, string(readAllowSpec(t)))
	want := map[string][]string{
		"ADMIN_GATE":   {"admin.expose.allow", "routes.backoffice.allow"},
		"PARTNER_GATE": {"admin.expose.allow"},
	}
	if got := a.GateSecrets(); !reflect.DeepEqual(got, want) {
		t.Errorf("GateSecrets = %v, want %v", got, want)
	}
}

// A value written where a secret's name goes is never repeated in the
// refusal: the error reaches the CLI's output and an agent's audit entry.
func TestRefusedTokenIsNotEchoed(t *testing.T) {
	const value = "hunter2-Super/Secret+Value=="
	for what, y := range map[string]string{
		"token":  allowSpec("[{token: \"" + value + "\"}]"),
		"header": allowSpec("[{token: GATE, header: \"Bearer " + value + "\"}]"),
		"route":  routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{token: \"" + value + "\"}]}\n"),
	} {
		a, err := Parse([]byte(y))
		if err == nil {
			err = a.Validate(sizes)
		}
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, e := range []string{"token=" + value, value, "ips=10.0.0.0/8," + value, value + "=x", "token=GATE,header=Bearer " + value} {
		if _, err := ParseAllowEntry(e); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("ParseAllowEntry(%q): %v", e, err)
		}
	}
}

// What YAML repeats through an alias or a merge key (<<) is read there as
// it is where it was written: an empty list, entry or condition is refused
// at each place it lands. The anchors sit in an env map, where the same
// keys are plain values that mean nothing.
func TestEmptyThroughAliasesRefused(t *testing.T) {
	const head = "version: 2\nname: x\nservices:\n  web:\n    image: a\n    env: "
	for _, c := range []struct{ name, y, place, want string }{
		{"list merged", head + "&e {allow: ~}\n  api:\n    image: a\n    expose: {<<: *e, port: 80, domain: api.example.net}\n",
			"services.api.expose.allow", "is empty: leave allow out for everybody"},
		{"list merged from a list", head + "&e {allow: ~}\n  api:\n    image: a\n    expose: {<<: [*e], port: 80, domain: api.example.net}\n",
			"services.api.expose.allow", "is empty: leave allow out for everybody"},
		{"expose an alias", head + "&e {port: 80, domain: api.example.net, allow: ~}\n  api:\n    image: a\n    expose: *e\n",
			"services.api.expose.allow", "is empty: leave allow out for everybody"},
		{"list an alias", head + "{E: &e ~}\n  api:\n    image: a\n    expose: {port: 80, domain: api.example.net, allow: *e}\n",
			"services.api.expose.allow", "is empty: leave allow out for everybody"},
		{"route merged", head + "&e {allow: ~}\nroutes:\n  back: {<<: *e, domain: back.example.net, port: 9100}\n",
			"routes.back.allow", "is empty: leave allow out for everybody"},
		{"entry an alias", head + "{E: &e ~}\n  api:\n    image: a\n    expose: {port: 80, domain: api.example.net, allow: [{token: GATE}, *e]}\n",
			"services.api.expose.allow[1]", "is empty: write its conditions or remove it"},
		{"condition merged", head + "&e {ips: ~}\n  api:\n    image: a\n    expose: {port: 80, domain: api.example.net, allow: [{<<: *e, token: GATE}]}\n",
			"services.api.expose.allow[0].ips", "is empty: an entry holds only the conditions it names"},
		{"condition an alias", head + "{E: &e \"\"}\n  api:\n    image: a\n    expose: {port: 80, domain: api.example.net, allow: [{ips: [10.0.0.0/8], token: *e}]}\n",
			"services.api.expose.allow[0].token", "is empty: an entry holds only the conditions it names"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := Parse([]byte(c.y))
			if err == nil {
				err = a.Validate(sizes)
			}
			if err == nil || !strings.Contains(err.Error(), c.place) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v\nwant %q at %q", err, c.want, c.place)
			}
		})
	}
	// A merge that a key of the mapping itself overrides is no empty list.
	ok := head + "&e {allow: ~}\n  api:\n    image: a\n    expose: {<<: *e, port: 80, domain: api.example.net, allow: [{ips: [10.0.0.0/8]}]}\n"
	if a, err := Parse([]byte(ok)); err != nil {
		t.Errorf("an overridden merge: %v", err)
	} else if err := a.Validate(sizes); err != nil {
		t.Errorf("an overridden merge: %v", err)
	}
}

// A list given as entries (the CLI's --entry) is refused in the words the
// server refuses the same list in, places and all (CheckAllow under
// "allow"); what only the entry form can get wrong is placed as well.
func TestParseAllowListSaysWhatTheServerSays(t *testing.T) {
	got, err := ParseAllowList([]string{"ips=203.0.113.0/24+2001:db8::/48", "header=X-Gate,token=GATE"})
	want := []AllowEntry{{IPs: []string{"203.0.113.0/24", "2001:db8::/48"}}, {Token: "GATE", Header: "X-Gate"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseAllowList = %+v, %v; want %+v", got, err, want)
	}
	many := func(n int, f func(i int) string) []string {
		var out []string
		for i := range n {
			out = append(out, f(i))
		}
		return out
	}
	for name, c := range map[string]struct {
		entries []string
		list    []AllowEntry
	}{
		"no condition":  {[]string{"ips=10.0.0.0/8", ""}, []AllowEntry{{IPs: []string{"10.0.0.0/8"}}, {}}},
		"host bits":     {[]string{"ips=10.0.0.1/8"}, []AllowEntry{{IPs: []string{"10.0.0.1/8"}}}},
		"twice":         {[]string{"ips=10.0.0.0/8+10.0.0.0/8"}, []AllowEntry{{IPs: []string{"10.0.0.0/8", "10.0.0.0/8"}}}},
		"header alone":  {[]string{"header=X-Gate"}, []AllowEntry{{Header: "X-Gate"}}},
		"authorization": {[]string{"token=GATE,header=authorization"}, []AllowEntry{{Token: "GATE", Header: "authorization"}}},
		"not a name":    {[]string{"token=sk-live-abc"}, []AllowEntry{{Token: "sk-live-abc"}}},
		"every address": {[]string{"ips=0.0.0.0/0"}, []AllowEntry{{IPs: []string{"0.0.0.0/0"}}}},
		"too many ranges": {
			many(65, func(i int) string { return fmt.Sprintf("ips=10.%d.0.0/16", i) }),
			func() []AllowEntry {
				var l []AllowEntry
				for i := range 65 {
					l = append(l, AllowEntry{IPs: []string{fmt.Sprintf("10.%d.0.0/16", i)}})
				}
				return l
			}(),
		},
		"too many tokens": {
			many(9, func(i int) string { return fmt.Sprintf("token=GATE_%d", i) }),
			func() []AllowEntry {
				var l []AllowEntry
				for i := range 9 {
					l = append(l, AllowEntry{Token: fmt.Sprintf("GATE_%d", i)})
				}
				return l
			}(),
		},
	} {
		_, err := ParseAllowList(c.entries)
		server := CheckAllow("allow", c.list)
		if err == nil || server == nil || err.Error() != server.Error() {
			t.Errorf("%s: ParseAllowList says %v; the server says %v", name, err, server)
		}
	}
	for s, want := range map[string]string{
		"ips":             "allow[1]: part 1 is not condition=value",
		"ips=":            "allow[1]: ips= names nothing",
		"token=A,token=B": "allow[1]: token is given twice",
		"port=80":         "allow[1]: part 1 names an unknown condition",
	} {
		if _, err := ParseAllowList([]string{"ips=10.0.0.0/8", s}); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("ParseAllowList(%q) = %v, want %q", s, err, want)
		}
	}
	// What was written where a condition goes is never repeated: it may be
	// a token's value.
	if _, err := ParseAllowList([]string{"sk-live-1234567890abcdef1234567890"}); err == nil || strings.Contains(err.Error(), "sk-live") {
		t.Errorf("a value pasted alone: %v", err)
	}
}
