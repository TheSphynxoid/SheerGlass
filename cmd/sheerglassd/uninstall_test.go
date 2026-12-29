package main

import (
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// uninstallDoc is "Removing SheerGlass from a box" in docs/install.md.
func uninstallDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/install.md")
	if err != nil {
		t.Fatal(err)
	}
	_, s, ok := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n## Removing SheerGlass from a box\n")
	if !ok {
		t.Fatal("docs/install.md has no such section")
	}
	s, _, _ = strings.Cut(s, "\n## ")
	return s
}

// Uninstalling names everything an install leaves on a box: a new unit or
// directory fails this until the steps say what becomes of it.
func TestUninstallNamesWhatIsInstalled(t *testing.T) {
	doc := uninstallDoc(t)
	want := append([]string{}, units.Names...)
	for _, p := range []string{path.Dir(defaultRequestFile), updateStateDir, config.DefaultAgentStateDir, path.Dir(defaultConfig),
		path.Dir(defaultReleases), defaultBackups, config.DefaultRegistryAuthFile, units.Dir,
		defaultBin + "/sheerglassd", defaultBin + "/sheerglass-agent", "/var/cache/sheerglassd", "/var/cache/sheerglass-agent",
		"/srv/sheerglass", "label=" + resolve.LabelManaged + "=true",
		// The tailnet pair on the ingress node, its volumes, and its device.
		ingress.TailnetName, ingress.CaddyTailnetName,
		strings.TrimSuffix(names.TailnetState(""), "-") + "-<", ingress.TailnetRunVolume, ingress.CaddyTailnetVolume} {
		want = append(want, p)
	}
	for _, w := range want {
		if !strings.Contains(doc, w) {
			t.Errorf("the section does not name %s", w)
		}
	}
	// What the sandbox of a unit may write is the box's too.
	all, err := units.All("127.0.0.1:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range all {
		for _, m := range regexp.MustCompile(`(?m)^(State|Cache)Directory=(.+)$`).FindAllStringSubmatch(u.Content, -1) {
			dir := map[string]string{"State": "/var/lib/", "Cache": "/var/cache/"}[m[1]] + m[2]
			if !strings.Contains(doc, dir) {
				t.Errorf("the section does not name %s of %s", dir, u.Name)
			}
		}
	}
}

// What can't be had later is asked for in the first step, and the promise at
// the top names what goes before the last one.
func TestUninstallWarnsInTime(t *testing.T) {
	doc := uninstallDoc(t)
	top, rest, _ := strings.Cut(doc, "**1. Save")
	one, _, _ := strings.Cut(rest, "**2. Stop")
	for _, want := range []string{"password of the target", "backup.self_target", "sheerglass status", "plain copies"} {
		if !strings.Contains(one, want) {
			t.Errorf("step 1 does not name %q", want)
		}
	}
	if !strings.Contains(top, "outside its volumes") {
		t.Error("the top does not say what step 3 deletes")
	}
	if !strings.Contains(doc, "stop_grace") || !strings.Contains(doc, "docker stop -t 600") {
		t.Error("stopping cuts a longer stop_grace short")
	}
}

// The steps touch only what is SheerGlass's, and delete data only after
// everything that keeps it or stops what uses it.
func TestUninstallStepsAreNarrowAndInOrder(t *testing.T) {
	doc := uninstallDoc(t)
	for _, bad := range []string{"prune", "docker rm -f", "docker rm -v", "rm -rf /srv\n", "rm -rf /var/lib\n", "name=sg-"} {
		for _, block := range regexp.MustCompile("(?s)```sh\n(.*?)```").FindAllStringSubmatch(doc, -1) {
			if strings.Contains(block[1], bad) {
				t.Errorf("a step runs %q", bad)
			}
		}
	}
	at := -1
	for _, step := range []string{"pg_dump", "systemctl disable --now sheerglass-agent.service", "docker stop", "docker rm", "rm -rf /usr/local/lib/sheerglass", "userdel sheerglass", "rm -rf /srv/sheerglass/volumes"} {
		i := strings.Index(doc, step)
		if i < 0 || i < at {
			t.Errorf("%q is missing, or comes too early", step)
		}
		at = max(at, i)
	}
}
