package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// hostileNames would end a quoted string, a list, a regular expression
// or the selector if they were not quoted and escaped.
var hostileNames = []string{
	`sg-p-a") or "sheerglass.app":*`,
	`sg-p-b|.*`,
	`sg-p-c"} or {__name__=~".+`,
	`sg-p-d\`,
	"sg-p-e\n_time:*",
}

// quotedList reads a LogsQL in(...) list of quoted strings at the start of
// s and returns its values and what follows the list.
func quotedList(t *testing.T, s string) ([]string, string) {
	t.Helper()
	var out []string
	for {
		lit, err := strconv.QuotedPrefix(s)
		if err != nil {
			t.Fatalf("list item at %q: %v", s, err)
		}
		v, _ := strconv.Unquote(lit)
		out = append(out, v)
		s = s[len(lit):]
		if strings.HasPrefix(s, ",") {
			s = s[1:]
			continue
		}
		if !strings.HasPrefix(s, ")") {
			t.Fatalf("list does not end at %q", s)
		}
		return out, s[1:]
	}
}

// expect consumes want at the start of s.
func expect(t *testing.T, s, want string) string {
	t.Helper()
	if !strings.HasPrefix(s, want) {
		t.Fatalf("selector part %q, want it to start with %q", s, want)
	}
	return s[len(want):]
}

// withSlash is names, each with and without Docker's leading "/".
func withSlash(names []string) []string {
	var out []string
	for _, n := range names {
		out = append(out, "/"+n, n)
	}
	return out
}

func TestLogsSelectorByContainers(t *testing.T) {
	ref := AppRef{Containers: []string{"sg-p-galerie-db", "sg-p-galerie-web"}, Runs: []string{"r-1", "r-2"}}

	// Containers or runs, and the service.
	s := LogsSelector(ref, LogsFilter{Service: "web"})
	rest := expect(t, s, `("container_name":in(`)
	got, rest := quotedList(t, rest)
	if !slices.Equal(got, withSlash(ref.Containers)) {
		t.Errorf("containers %q, want %q", got, withSlash(ref.Containers))
	}
	rest = expect(t, rest, ` or "sheerglass.run":in(`)
	got, rest = quotedList(t, rest)
	if !slices.Equal(got, ref.Runs) {
		t.Errorf("runs %q", got)
	}
	if rest != `) "sheerglass.service":="web"` {
		t.Errorf("after the runs: %q", rest)
	}
	if strings.Contains(s, "sheerglass.app") || strings.Contains(s, "sheerglass.org") {
		t.Errorf("selector %q reads the name labels", s)
	}

	// No runs: containers only. A resource's containers narrow it.
	s = LogsSelector(AppRef{Containers: ref.Containers}, LogsFilter{Containers: []string{"sg-p-galerie-db"}})
	if want := `("container_name":in("/sg-p-galerie-db","sg-p-galerie-db","/sg-p-galerie-web","sg-p-galerie-web")) "container_name":in("/sg-p-galerie-db","sg-p-galerie-db")`; s != want {
		t.Errorf("resource selector %q, want %q", s, want)
	}

	// Runs only.
	if s, want := LogsSelector(AppRef{Runs: []string{"r-1"}}, LogsFilter{}), `("sheerglass.run":in("r-1"))`; s != want {
		t.Errorf("runs selector %q, want %q", s, want)
	}

	// Hostile names and runs stay values: every item reads back as given,
	// and the selector's structure is unchanged.
	hostile := AppRef{Containers: hostileNames, Runs: hostileNames}
	s = LogsSelector(hostile, LogsFilter{Service: `web" or *`})
	rest = expect(t, s, `("container_name":in(`)
	got, rest = quotedList(t, rest)
	if !slices.Equal(got, withSlash(hostileNames)) {
		t.Errorf("hostile containers read back as %q", got)
	}
	rest = expect(t, rest, ` or "sheerglass.run":in(`)
	got, rest = quotedList(t, rest)
	if !slices.Equal(got, hostileNames) {
		t.Errorf("hostile runs read back as %q", got)
	}
	rest = expect(t, rest, `) "sheerglass.service":=`)
	if v, err := strconv.Unquote(rest); err != nil || v != `web" or *` {
		t.Errorf("service %q: %q, %v", rest, v, err)
	}
	if strings.Contains(s, "\n") {
		t.Errorf("selector %q holds a raw newline", s)
	}
}

// promRegex reads a selector {container_name=~"<re>"} and returns <re>.
func promRegex(t *testing.T, s string) string {
	t.Helper()
	rest := expect(t, s, `{container_name=~`)
	lit, err := strconv.QuotedPrefix(rest)
	if err != nil {
		t.Fatalf("selector %q: %v", s, err)
	}
	if rest[len(lit):] != "}" {
		t.Fatalf("selector %q goes on after its string: %q", s, rest[len(lit):])
	}
	re, _ := strconv.Unquote(lit)
	return re
}

func TestMetricsSelectorByContainers(t *testing.T) {
	names := []string{"sg-p-galerie-db", "sg-p-galerie-web"}
	s := MetricsSelector(AppRef{Containers: names, Runs: []string{"r-1"}})
	if want := `{container_name=~"^/?(?:sg-p-galerie-db|sg-p-galerie-web)$"}`; s != want {
		t.Errorf("selector %q, want %q", s, want)
	}
	re := regexp.MustCompile(promRegex(t, s))
	for _, n := range names {
		if !re.MatchString(n) || !re.MatchString("/"+n) {
			t.Errorf("%s does not match %s", re, n)
		}
	}
	for _, n := range []string{"sg-p-galerie-dbx", "xsg-p-galerie-db", "sg-p-galerie", "r-1", ""} {
		if re.MatchString(n) {
			t.Errorf("%s matches %q", re, n)
		}
	}

	// Hostile names are matched literally and nothing else is.
	s = MetricsSelector(AppRef{Containers: hostileNames})
	re = regexp.MustCompile(promRegex(t, s))
	for _, n := range hostileNames {
		if !re.MatchString(n) || !re.MatchString("/"+n) {
			t.Errorf("%s does not match the hostile %q", re, n)
		}
	}
	for _, n := range []string{"sg-p-b", "sg-p-bx", "anything", `sg-p-a`, `sg-p-d`, "sg-p-e"} {
		if re.MatchString(n) {
			t.Errorf("%s matches %q", re, n)
		}
	}
}

// An app with nothing recorded selects nothing: the stores are not asked.
func TestEmptyRefAsksNothing(t *testing.T) {
	asked := 0
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		http.Error(w, "asked", http.StatusTeapot)
	}))
	defer hs.Close()
	q := &Query{MetricsURL: hs.URL, LogsURL: hs.URL, HTTP: hs.Client()}
	ctx := context.Background()
	rc, err := q.Logs(ctx, AppRef{}, LogsFilter{}, time.Hour, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(rc); len(b) != 0 {
		t.Errorf("logs = %q", b)
	}
	if s, err := q.Metrics(ctx, "galerie", AppRef{Runs: []string{"r-1"}}); err != nil || s.App != "galerie" || s.Services == nil || len(s.Services) != 0 {
		t.Errorf("metrics = %+v, %v", s, err)
	}
	if s, err := q.Series(ctx, "galerie", AppRef{}, time.Hour, time.Minute); err != nil || len(s.Times) == 0 || len(s.CPU) != 0 {
		t.Errorf("series = %+v, %v", s, err)
	}
	if asked != 0 {
		t.Errorf("the stores were asked %d times", asked)
	}
}
