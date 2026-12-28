package spec

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// tailnetSpec is a version 2 spec whose service web is exposed with the
// given allow and the given extra expose keys (YAML, "" for none).
func tailnetSpec(allow, extra string) string {
	s := allowSpec(allow)
	if extra != "" {
		s += "      " + extra + "\n"
	}
	return s
}

// A tailnet entry reads from a file, from JSON and from the CLI's form,
// alone or with ranges, a token and tags, and comes back the same.
func TestTailnetEntryParses(t *testing.T) {
	a := mustParse(t, tailnetSpec("[{tailnet: true}, {tailnet: true, ips: [100.64.0.7/32], token: GATE, header: X-Gate}, {tailnet: true, tailnet_tags: [tag:ci, tag:build-2]}]", ""))
	if err := a.Validate(sizes); err != nil {
		t.Fatalf("validate: %v", err)
	}
	want := []AllowEntry{
		{Tailnet: true},
		{IPs: []string{"100.64.0.7/32"}, Token: "GATE", Header: "X-Gate", Tailnet: true},
		{Tailnet: true, TailnetTags: []string{"tag:ci", "tag:build-2"}},
	}
	if got := a.Services["web"].Expose.Allow; !reflect.DeepEqual(got, want) {
		t.Fatalf("allow = %+v, want %+v", got, want)
	}
	if errs := checkYAML(t, tailnetSpec("[{tailnet: true}, {tailnet: true, tailnet_tags: [tag:ci]}]", "tailnet_dns: public")); len(errs) > 0 {
		t.Errorf("the schema refuses a tailnet list: %v", errs)
	}
	// Written back, read again: the same.
	out, err := yaml.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := Parse(out); err != nil || !reflect.DeepEqual(b.Services["web"].Expose, a.Services["web"].Expose) {
		t.Errorf("written back: %v\n%s", err, out)
	}
	// The CLI's form: tailnet is a bare word, tags joined by +.
	for _, e := range want {
		s := e.String()
		got, err := ParseAllowEntry(s)
		if err != nil || !reflect.DeepEqual(got, e) {
			t.Errorf("ParseAllowEntry(%q) = %+v, %v; want %+v", s, got, err, e)
		}
	}
	if s := want[2].String(); s != "tailnet,tailnet_tags=tag:ci+tag:build-2" {
		t.Errorf("String = %q", s)
	}
	for in, w := range map[string]string{
		"tailnet":                                 "tailnet",
		" tailnet , ips=100.64.0.0/10":            "ips=100.64.0.0/10,tailnet",
		"tailnet_tags=tag:a + tag:b,tailnet":      "tailnet,tailnet_tags=tag:a+tag:b",
		"token=GATE,tailnet,header=x-gate":        "token=GATE,header=x-gate,tailnet",
		"ips=fd7a:115c:a1e0::/48,tailnet,token=A": "ips=fd7a:115c:a1e0::/48,token=A,tailnet",
	} {
		got, err := ParseAllowEntry(in)
		if err != nil || got.String() != w {
			t.Errorf("ParseAllowEntry(%q) = %q, %v; want %q", in, got.String(), err, w)
		}
	}
	if l, err := ParseAllowList([]string{"tailnet", "ips=203.0.113.0/24"}); err != nil || len(l) != 2 || !l[0].Tailnet {
		t.Errorf("ParseAllowList = %+v, %v", l, err)
	}
	// JSON, as an override's list comes.
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseAllowJSON(b); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ParseAllowJSON(%s) = %+v, %v", b, got, err)
	}
	if strings.Contains(string(b), `"tailnet":false`) {
		t.Errorf("an entry without tailnet writes it: %s", b)
	}
	// Kinds name the condition; the tags are part of it.
	if k := want[1].Kinds(); !slices.Equal(k, []string{"ips", "token", "tailnet"}) {
		t.Errorf("kinds = %v", k)
	}
	if k := want[2].Kinds(); !slices.Equal(k, []string{"tailnet"}) {
		t.Errorf("kinds = %v", k)
	}
	// Fields says the entry as the CLI writes it.
	for _, f := range Fields(a) {
		if f.Path == "services.web.expose.allow" && !strings.Contains(f.Value, "tailnet,tailnet_tags=tag:ci+tag:build-2") {
			t.Errorf("fields: %q", f.Value)
		}
	}
	// A route takes the condition too.
	r := mustParse(t, routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{tailnet: true}]}\n"))
	if err := r.Validate(sizes); err != nil || !r.Routes["back"].Allow[0].Tailnet {
		t.Errorf("route: %+v, %v", r.Routes["back"].Allow, err)
	}
}

// What a tailnet entry may not hold, in every form an entry comes in.
var tailnetRefusals = []refusal{
	{name: "tailnet false", y: allowSpec("[{tailnet: false}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is false: leave tailnet out"},
	{name: "tailnet false beside ips", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: false}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is false: leave tailnet out"},
	{name: "tailnet off", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: off}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is not true or false: write true, or leave tailnet out"},
	{name: "tailnet no", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: no}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is not true or false: write true, or leave tailnet out"},
	{name: "tailnet N", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: N}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is not true or false: write true, or leave tailnet out"},
	{name: "tailnet yes", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: yes}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is not true or false: write true, or leave tailnet out"},
	{name: "tailnet False", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: False}]"), place: "services.web.expose.allow[0].tailnet",
		want: "is false: leave tailnet out"},
	{name: "tailnet null", y: allowSpec("[{ips: [10.0.0.0/8], tailnet: }]"), place: "services.web.expose.allow[0].tailnet",
		want: "is empty: an entry holds only the conditions it names"},
	{name: "tags without tailnet", y: allowSpec("[{ips: [10.0.0.0/8], tailnet_tags: [tag:ci]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "needs tailnet", entry: "ips=10.0.0.0/8,tailnet_tags=tag:ci"},
	{name: "tags alone", y: allowSpec("[{tailnet_tags: [tag:ci]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "needs tailnet", entry: "tailnet_tags=tag:ci"},
	{name: "empty tags", y: allowSpec("[{tailnet: true, tailnet_tags: []}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "is empty: an entry holds only the conditions it names"},
	{name: "null tags", y: allowSpec("[{tailnet: true, tailnet_tags: }]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "is empty: an entry holds only the conditions it names"},
	{name: "null tag", y: allowSpec("[{tailnet: true, tailnet_tags: [tag:ci, ~]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "holds an empty tag"},
	{name: "tag without prefix", y: allowSpec("[{tailnet: true, tailnet_tags: [ci]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "item 1 is not a tag like tag:ci", entry: "tailnet,tailnet_tags=ci"},
	{name: "tag of a digit", y: allowSpec("[{tailnet: true, tailnet_tags: [tag:ci, \"tag:1ci\"]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "item 2 is not a tag like tag:ci", entry: "tailnet,tailnet_tags=tag:ci+tag:1ci"},
	{name: "tag with a space", y: allowSpec("[{tailnet: true, tailnet_tags: [\"tag:c i\"]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "item 1 is not a tag like tag:ci", entry: "tailnet,tailnet_tags=tag:c i"},
	{name: "tag twice", y: allowSpec("[{tailnet: true, tailnet_tags: [tag:ci, tag:ci]}]"), place: "services.web.expose.allow[0].tailnet_tags",
		want: "item 2 is given twice", entry: "tailnet,tailnet_tags=tag:ci+tag:ci"},
	{name: "too many tags", y: allowSpec("[{tailnet: true, tailnet_tags: [" + manyTags(MaxTailnetTags+1, ", ") + "]}]"),
		place: "services.web.expose.allow[0].tailnet_tags", want: "holds 17 tags; at most 16", entry: "tailnet,tailnet_tags=" + manyTags(MaxTailnetTags+1, "+")},
	{name: "header without token on the tailnet", y: allowSpec("[{tailnet: true, header: X-Gate}]"), place: "services.web.expose.allow[0].header",
		want: "needs a token", entry: "tailnet,header=X-Gate"},
	{name: "route tailnet false", y: routeSpec("  back: {domain: back.example.net, port: 9100, allow: [{tailnet: false}]}\n"),
		place: "routes.back.allow[0].tailnet", want: "is false: leave tailnet out"},
}

func manyTags(n int, sep string) string {
	t := make([]string, n)
	for i := range t {
		t[i] = "tag:t" + string(rune('a'+i))
	}
	return strings.Join(t, sep)
}

func init() { allowRefusals = append(allowRefusals, tailnetRefusals...) }

// Each refusal of a tailnet entry, from a file; JSON and the CLI's form
// refuse the same (TestParseAllowJSONRefusesWhatTheFileRefuses and
// TestParseAllowEntryRoundTrips, which allowRefusals feeds).
func TestTailnetRefusals(t *testing.T) {
	checkRefusals(t, tailnetRefusals)
	for in, want := range map[string]string{
		"tailnet=true":         "tailnet takes no value: write tailnet alone",
		"tailnet,tailnet":      "tailnet is given twice",
		"tailnet_tags=":        "tailnet_tags= names nothing",
		"TAILNET":              "part 1 is not condition=value",
		"tailnet,tailnet_tags": "part 2 is not condition=value",
	} {
		if _, err := ParseAllowEntry(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseAllowEntry(%q) = %v, want %q", in, err, want)
		}
	}
	for j, want := range map[string]string{
		`[{"tailnet": false}]`:                         "allow[0].tailnet is false: leave tailnet out",
		`[{"tailnet": null}]`:                          "allow[0].tailnet is empty",
		`[{"tailnet": "true"}]`:                        "allow[0].tailnet is not true",
		`[{"tailnet": true, "tailnet_tags": "tag:a"}]`: "allow[0].tailnet_tags is not a list of tags",
		`[{"tailnet": true, "tailnet_tags": [null]}]`:  "allow[0].tailnet_tags holds an empty tag",
		`[{"tailnet": true, "tailnet_tags": [""]}]`:    "allow[0].tailnet_tags holds an empty tag",
		`[{"TAILNET": true}]`:                          "allow[0] names an unknown condition",
	} {
		if _, err := ParseAllowJSON([]byte(j)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseAllowJSON(%s) = %v, want %q", j, err, want)
		}
	}
	for _, c := range []struct{ name, src, want string }{
		{"tag form", allowSpec("[{tailnet: true, tailnet_tags: [ci]}]"), "does not match"},
		{"tailnet_dns other", tailnetSpec("[{tailnet: true}]", "tailnet_dns: private"), "is not one of"},
	} {
		if errs := checkYAML(t, c.src); !strings.Contains(strings.Join(errs, "\n"), c.want) {
			t.Errorf("%s: schema errors %q, want one with %q", c.name, errs, c.want)
		}
	}
}

// tailnet_dns: public is a record of the tailnet address in public DNS: only
// a list every entry of which holds tailnet may ask for it (Decision 9).
func TestTailnetDNSNeedsAllTailnet(t *testing.T) {
	ok := mustParse(t, tailnetSpec("[{tailnet: true}, {tailnet: true, token: GATE}]", "tailnet_dns: public"))
	if err := ok.Validate(sizes); err != nil {
		t.Fatalf("an all-tailnet list: %v", err)
	}
	if ok.Services["web"].Expose.TailnetDNS != TailnetDNSPublic {
		t.Errorf("tailnet_dns = %q", ok.Services["web"].Expose.TailnetDNS)
	}
	for name, c := range map[string]struct{ y, want string }{
		"a mixed list":  {tailnetSpec("[{tailnet: true}, {ips: [203.0.113.0/24]}]", "tailnet_dns: public"), "services.web.expose.tailnet_dns: public needs every entry of allow to hold tailnet"},
		"no list":       {"version: 2\nname: x\nservices:\n  web:\n    image: a\n    expose: {port: 80, domain: web.example.net, tailnet_dns: public}\n", "services.web.expose.tailnet_dns: public needs every entry of allow to hold tailnet"},
		"another value": {tailnetSpec("[{tailnet: true}]", "tailnet_dns: split"), `services.web.expose.tailnet_dns "split" must be public, or left out for split DNS`},
		"in a version 1 file": {"name: x\nservices:\n  web:\n    image: a\n    expose: {port: 80, domain: web.example.net, tailnet_dns: public}\n",
			"services.web.expose.tailnet_dns needs `version: 2`"},
	} {
		a, err := Parse([]byte(c.y))
		if err == nil {
			err = a.Validate(sizes)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// The rule on its own, as the server checks the list an override serves.
	e := &Expose{Port: 80, Domain: "web.example.net", TailnetDNS: TailnetDNSPublic}
	for _, c := range []struct {
		l  []AllowEntry
		ok bool
	}{
		{nil, false},
		{[]AllowEntry{{Tailnet: true}}, true},
		{[]AllowEntry{{Tailnet: true}, {Token: "GATE"}}, false},
	} {
		if got := TailnetDNSRefusal("web", e, c.l) == ""; got != c.ok {
			t.Errorf("%+v: refused %v", c.l, !got)
		}
	}
	if TailnetDNSRefusal("web", &Expose{}, []AllowEntry{{Token: "GATE"}}) != "" {
		t.Error("split DNS (no tailnet_dns) is refused")
	}
	// Written back without it, a spec keeps no tailnet_dns key.
	plain := mustParse(t, tailnetSpec("[{tailnet: true}]", ""))
	if out, err := yaml.Marshal(plain); err != nil || strings.Contains(string(out), "tailnet_dns") {
		t.Errorf("written back: %v\n%s", err, out)
	}
	if !plain.UsesTailnet() || mustParse(t, allowSpec("[{token: GATE}]")).UsesTailnet() {
		t.Error("UsesTailnet")
	}
}

// What a change of a tailnet entry opens and closes is said like any
// other's: the tailnet, its ranges and its tags are what an entry asks
// beside an address.
func TestAllowDiffTailnet(t *testing.T) {
	office := AllowEntry{IPs: []string{"203.0.113.0/24"}}
	tn := AllowEntry{Tailnet: true}
	for _, c := range []struct {
		name          string
		from, to      []AllowEntry
		opens, closes []string
	}{
		{name: "the tailnet added", from: []AllowEntry{office}, to: []AllowEntry{office, tn},
			opens: []string{"admits requests from the tailnet"}},
		{name: "ranges held to the tailnet", from: []AllowEntry{office}, to: []AllowEntry{{IPs: office.IPs, Tailnet: true}},
			opens:  []string{"admits requests from the tailnet at `203.0.113.0/24`"},
			closes: []string{"no longer admits requests from `203.0.113.0/24`"}},
		{name: "tags added", from: []AllowEntry{tn}, to: []AllowEntry{{Tailnet: true, TailnetTags: []string{"tag:ci"}}},
			opens:  []string{"admits requests from the tailnet, and its devices tagged `tag:ci`"},
			closes: []string{"no longer admits requests from the tailnet"}},
		{name: "a token on the tailnet", from: nil, to: []AllowEntry{{Tailnet: true, Token: "GATE"}},
			closes: []string{"everybody not in this list is cut off, live users included: it admits only requests from the tailnet with the token `GATE` as a Bearer token"}},
		{name: "same tags in another order", from: []AllowEntry{{Tailnet: true, TailnetTags: []string{"tag:a", "tag:b"}}},
			to: []AllowEntry{{Tailnet: true, TailnetTags: []string{"tag:b", "tag:a"}}}},
	} {
		opens, closes := AllowDiff(c.from, c.to)
		if !slices.Equal(opens, c.opens) || !slices.Equal(closes, c.closes) {
			t.Errorf("%s:\nopens  %q\nwant   %q\ncloses %q\nwant   %q", c.name, opens, c.opens, closes, c.closes)
		}
	}
	if d := DescribeAllow([]AllowEntry{{Tailnet: true, IPs: []string{"100.64.0.7/32"}, TailnetTags: []string{"tag:ci"}}}); d !=
		"requests from the tailnet at `100.64.0.7/32`, and its devices tagged `tag:ci`" {
		t.Errorf("DescribeAllow = %q", d)
	}
}
