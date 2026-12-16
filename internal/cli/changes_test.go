package cli

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/docs"
)

// testdata/commands.txt names every command with the release that brought
// it, and every one that a release removed. It must fit the usage text, and
// each of those since v0.15.0 must be named in that release's entry in
// docs/changes.md: an agent that knows an older release finds it there.
func TestChangesNameEveryCommand(t *testing.T) {
	b, err := os.ReadFile("testdata/commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := docs.Topic("changes")
	entry := map[string]string{}
	for _, r := range docs.Changes(list) {
		entry[r.Version] = strings.Join(strings.Fields(r.Changes), " ")
	}
	newest := docs.Changes(list)[0].Version
	var listed []string
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		at := strings.LastIndex(line, " ")
		command, version := strings.TrimSpace(line[:at]), line[at+1:]
		command, removed := strings.CutPrefix(command, "removed: ")
		if !removed {
			if slices.Contains(listed, command) {
				t.Errorf("testdata/commands.txt names %q twice", command)
			}
			listed = append(listed, command)
		}
		if version == "-" && !removed {
			continue
		}
		if !semver.IsValid(version) || entry[version] == "" {
			t.Errorf("%q: docs/changes.md has no entry %q (the newest is %s)", command, version, newest)
			continue
		}
		checked++
		// Whole: "notify mute" is not named by "notify mutes".
		if !regexp.MustCompile("sheerglass " + regexp.QuoteMeta(command) + "[` ]").MatchString(entry[version]) {
			t.Errorf("the entry %s in docs/changes.md does not name `sheerglass %s`", version, command)
		}
	}
	commands := usageCommands(usage, "commands:")
	slices.Sort(commands)
	commands = slices.Compact(commands)
	for _, c := range commands {
		if !slices.Contains(listed, c) {
			t.Errorf("`sheerglass %s` is new: add it to testdata/commands.txt with the coming release, and to that release's entry in docs/changes.md", c)
		}
	}
	for _, c := range listed {
		if !slices.Contains(commands, c) {
			t.Errorf("`sheerglass %s` is gone: write \"removed: %s\" with the coming release in testdata/commands.txt, and name it in that release's entry in docs/changes.md", c, c)
		}
	}
	if checked < 30 {
		t.Errorf("only %d commands checked", checked)
	}
}
