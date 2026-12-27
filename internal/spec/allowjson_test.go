package spec

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// allowAsJSON is the list at services.web.expose.allow of the spec y,
// written as JSON as an override's list comes: YAML's null forms become
// JSON's null.
func allowAsJSON(t *testing.T, y string) (string, bool) {
	t.Helper()
	var root map[string]any
	if err := yaml.Unmarshal([]byte(y), &root); err != nil {
		return "", false
	}
	svcs, _ := root["services"].(map[string]any)
	web, _ := svcs["web"].(map[string]any)
	exp, _ := web["expose"].(map[string]any)
	l, ok := exp["allow"]
	if !ok {
		return "", false
	}
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

// A list given as JSON is refused for everything a file's list is refused
// for, at the same place under "allow", with the rule's own sentence: the
// forms YAML reads as nothing (null, "", [], a null item) are empty in JSON
// too.
func TestParseAllowJSONRefusesWhatTheFileRefuses(t *testing.T) {
	n := 0
	for _, c := range allowRefusals {
		if !strings.HasPrefix(c.place, "services.web.expose.allow") || strings.Contains(c.want, "version") || strings.Contains(c.want, "needs expose.domain") {
			continue
		}
		j, ok := allowAsJSON(t, c.y)
		if !ok {
			t.Errorf("%s: no list in the spec", c.name)
			continue
		}
		n++
		place := strings.Replace(c.place, "services.web.expose.allow", "allow", 1)
		_, err := ParseAllowJSON([]byte(j))
		if err == nil || !strings.Contains(err.Error(), place) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: ParseAllowJSON(%.100s) = %v, want %q at %q", c.name, j, err, c.want, place)
		}
	}
	if n < 40 {
		t.Errorf("only %d refusals were sent as JSON", n)
	}
	for j, want := range map[string]string{
		`null`:                                   "allow is empty",
		`[]`:                                     "allow is empty",
		`[{}]`:                                   "allow[0] holds no condition",
		`[null]`:                                 "allow[0] is empty: write its conditions",
		`[{"ips": null, "token": "GATE"}]`:       "allow[0].ips is empty",
		`[{"ips": [], "token": "GATE"}]`:         "allow[0].ips is empty",
		`[{"ips": ["10.0.0.0/8"], "token": ""}]`: "allow[0].token is empty",
		`[{"ips": ["10.0.0.0/8"], "token": null}]`:   "allow[0].token is empty",
		`[{"token": "GATE", "header": ""}]`:          "allow[0].header is empty",
		`[{"ips": ["10.0.0.0/8", null]}]`:            "allow[0].ips holds an empty range",
		`[{"ips": ["10.0.0.0/8", ""]}]`:              "allow[0].ips holds an empty range",
		`[{"IPS": ["10.0.0.0/8"]}]`:                  "allow[0] names an unknown condition",
		`[{"ips": ["10.0.0.0/8"], "tailnet": true}]`: "allow[0] names an unknown condition",
		`[{"ips": "10.0.0.0/8"}]`:                    "allow[0].ips is not a list",
		`[{"token": 5}]`:                             "allow[0].token is not a string",
		`["ips=10.0.0.0/8"]`:                         "allow[0] is not an entry",
		`{"ips": ["10.0.0.0/8"]}`:                    "allow is not a JSON list",
	} {
		if _, err := ParseAllowJSON([]byte(j)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseAllowJSON(%s) = %v, want %q", j, err, want)
		}
	}
}

// What JSON writes of a list reads back the same, and what is refused
// never repeats a value written where a name goes.
func TestParseAllowJSONRoundTrips(t *testing.T) {
	b, err := json.Marshal(validEntries)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAllowJSON(b)
	if err != nil || !reflect.DeepEqual(got, validEntries) {
		t.Errorf("ParseAllowJSON(%s) = %+v, %v", b, got, err)
	}
	const value = "hunter2-Super/Secret+Value=="
	for _, j := range []string{
		`[{"token": "` + value + `"}]`,
		`[{"token": "GATE", "header": "Bearer ` + value + `"}]`,
		`[{"` + value + `": ["10.0.0.0/8"]}]`,
		`[{"ips": ["10.0.0.0/8"], "` + value + `": "x"}]`,
	} {
		if _, err := ParseAllowJSON([]byte(j)); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("ParseAllowJSON(%s): %v", j, err)
		}
	}
}

// AllowDiff says what a change opens and what it closes: a first list cuts
// off everybody else, the last taken away opens to everybody, and between
// two lists a range or a token that comes opens and one that goes closes.
func TestAllowDiff(t *testing.T) {
	office := AllowEntry{IPs: []string{"203.0.113.0/24"}}
	home := AllowEntry{IPs: []string{"198.51.100.7/32"}}
	gate := AllowEntry{Token: "GATE"}
	opsFrom := AllowEntry{Token: "OPS", Header: "x-ops", IPs: []string{"192.0.2.0/24"}}
	for _, c := range []struct {
		name          string
		from, to      []AllowEntry
		opens, closes []string
	}{
		{name: "everybody stays", from: nil, to: nil},
		{name: "same list", from: []AllowEntry{office, gate}, to: []AllowEntry{gate, office}},
		{name: "first list", from: nil, to: []AllowEntry{office, gate},
			closes: []string{"everybody not in this list is cut off, live users included: it admits only requests from `203.0.113.0/24`; or requests with the token `GATE` as a Bearer token"}},
		{name: "last list removed", from: []AllowEntry{office}, to: nil,
			opens: []string{"opens it to everybody: anyone may reach it, not only requests from `203.0.113.0/24`"}},
		{name: "widen by a range", from: []AllowEntry{office}, to: []AllowEntry{office, home},
			opens: []string{"admits requests from `198.51.100.7/32`"}},
		{name: "widen in one entry", from: []AllowEntry{office}, to: []AllowEntry{{IPs: []string{"203.0.113.0/24", "198.51.100.7/32"}}},
			opens: []string{"admits requests from `198.51.100.7/32`"}},
		{name: "narrow by a range", from: []AllowEntry{office, home}, to: []AllowEntry{home},
			closes: []string{"no longer admits requests from `203.0.113.0/24`"}},
		{name: "a token added", from: []AllowEntry{office}, to: []AllowEntry{office, opsFrom},
			opens: []string{"admits the token `OPS` in `X-Ops` from `192.0.2.0/24`"}},
		{name: "a token taken away", from: []AllowEntry{office, gate}, to: []AllowEntry{office},
			closes: []string{"no longer admits the token `GATE` as a Bearer token from any address"}},
		{name: "a token held to a range", from: []AllowEntry{gate}, to: []AllowEntry{{Token: "GATE", IPs: []string{"192.0.2.0/24"}}},
			closes: []string{"no longer admits the token `GATE` as a Bearer token from any address, only the token `GATE` as a Bearer token from `192.0.2.0/24`"}},
		{name: "a token from anywhere", from: []AllowEntry{opsFrom}, to: []AllowEntry{{Token: "OPS", Header: "X-Ops"}},
			opens: []string{"admits the token `OPS` in `X-Ops` from any address, not only the token `OPS` in `X-Ops` from `192.0.2.0/24`"}},
		{name: "the header moves", from: []AllowEntry{gate}, to: []AllowEntry{{Token: "GATE", Header: "X-Gate"}},
			opens:  []string{"admits the token `GATE` in `X-Gate` from any address"},
			closes: []string{"no longer admits the token `GATE` as a Bearer token from any address"}},
		{name: "swap", from: []AllowEntry{office}, to: []AllowEntry{home},
			opens:  []string{"admits requests from `198.51.100.7/32`"},
			closes: []string{"no longer admits requests from `203.0.113.0/24`"}},
	} {
		opens, closes := AllowDiff(c.from, c.to)
		if !slices.Equal(opens, c.opens) || !slices.Equal(closes, c.closes) {
			t.Errorf("%s:\nopens  %q\nwant   %q\ncloses %q\nwant   %q", c.name, opens, c.opens, closes, c.closes)
		}
	}
}
