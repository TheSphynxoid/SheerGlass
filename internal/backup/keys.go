package backup

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// Some restic backends read their access keys from restic's environment, which
// is the environment of whatever runs restic: the server's unit for the control
// plane's own backup, the agent's for an app's, the shell for `sheerglassd
// restore`. SheerGlass gives restic the repository and its password only. So
// such a repository works once the keys are in that environment (a systemd
// drop-in), or once restic finds them another way (an instance role, a
// credentials file), which nobody can tell from here.
//
// SheerGlass never refuses such a target and never stops restic from running:
// it says when the variables are missing, and a run that fails then gives that
// reason first. It names the variables, never a value.

// keyedBackend is a restic backend that reads keys from the environment.
type keyedBackend struct {
	scheme string
	// sets are the ways to give the keys: restic finds them when every
	// variable of one set is there. The first is the one a reason names.
	sets [][]string
}

// keyedBackends are the backends restic reads keys for from the environment.
// rclone: has a configuration of its own, and sftp:, rest: and local folders
// need no keys.
var keyedBackends = []keyedBackend{
	{"s3", [][]string{{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, {"AWS_PROFILE"}, {"AWS_SHARED_CREDENTIALS_FILE"}}},
	{"b2", [][]string{{"B2_ACCOUNT_ID", "B2_ACCOUNT_KEY"}}},
	{"azure", [][]string{{"AZURE_ACCOUNT_NAME", "AZURE_ACCOUNT_KEY"}, {"AZURE_ACCOUNT_NAME", "AZURE_ACCOUNT_SAS"}}},
	{"gs", [][]string{{"GOOGLE_PROJECT_ID", "GOOGLE_APPLICATION_CREDENTIALS"}, {"GOOGLE_PROJECT_ID", "GOOGLE_ACCESS_TOKEN"}}},
	{"swift", [][]string{{"OS_AUTH_URL"}, {"ST_AUTH"}}},
}

// keyedBackendOf is repo's backend when it reads keys from the environment.
func keyedBackendOf(repo string) (keyedBackend, bool) {
	scheme, _, ok := strings.Cut(strings.TrimSpace(repo), ":")
	if !ok {
		return keyedBackend{}, false
	}
	scheme = strings.ToLower(scheme)
	for _, b := range keyedBackends {
		if b.scheme == scheme {
			return b, true
		}
	}
	return keyedBackend{}, false
}

// KeyedScheme is repo's backend ("s3", "b2", ...) when it reads access keys
// from the environment, "" when it needs none.
func KeyedScheme(repo string) string {
	b, _ := keyedBackendOf(repo)
	return b.scheme
}

// IsKeyedScheme reports whether s is one of KeyedScheme's answers, exactly:
// a node's report keeps only such names.
func IsKeyedScheme(s string) bool {
	for _, b := range keyedBackends {
		if b.scheme == s {
			return true
		}
	}
	return false
}

// KeyedSchemes is how many backends read keys from the environment: the most
// names a node's report can hold.
func KeyedSchemes() int { return len(keyedBackends) }

// MissingKeys is the variables that repo's backend needs and getenv doesn't
// have: those of its first way to give them, nil when one way is complete or
// the backend needs none.
func MissingKeys(repo string, getenv func(string) string) []string {
	b, ok := keyedBackendOf(repo)
	if !ok {
		return nil
	}
	for _, set := range b.sets {
		complete := true
		for _, v := range set {
			complete = complete && getenv(v) != ""
		}
		if complete {
			return nil
		}
	}
	return b.sets[0]
}

// SchemeKeys is the variables a reason names for scheme (KeyedScheme), nil for
// another.
func SchemeKeys(scheme string) []string {
	b, ok := keyedBackendOf(scheme + ":")
	if !ok {
		return nil
	}
	return b.sets[0]
}

// The units that run restic, as a reason names them. Shell is a command run
// by a person (sheerglassd restore).
const (
	ServerUnit = units.Server
	AgentUnit  = units.Agent
	Shell      = ""
)

// NoKeysReason says that target's repository of scheme needs the variables
// vars, which the environment of unit (ServerUnit, AgentUnit or Shell) lacks.
// It names the variables and the drop-in, never a value.
func NoKeysReason(target, scheme string, vars []string, unit string) string {
	names := strings.Join(vars, " and ")
	verb := "is"
	if len(vars) > 1 {
		verb = "are"
	}
	if unit == Shell {
		return fmt.Sprintf("target %s: its %s: repository needs access keys, and %s %s not set where this command runs, so restic finds none "+
			"unless an instance role or a credentials file gives them. Set them first (with sudo, keep them with sudo -E; see \"Keys for a cloud repository\" in docs/install.md)",
			target, scheme, names, verb)
	}
	return fmt.Sprintf("target %s: its %s: repository needs access keys, and %s %s not set for %s, so restic finds none "+
		"unless an instance role or a credentials file gives them. Add them with a drop-in, %s/%s.d/backup-keys.conf (see \"Keys for a cloud repository\" in docs/install.md)",
		target, scheme, names, verb, strings.TrimSuffix(unit, ".service"), units.Dir, unit)
}

// noKeys is NoKeysReason for t where this process runs restic, "" when its
// environment has the keys or t needs none.
func (r *Restic) noKeys(t string, repo string) string {
	getenv := r.Getenv
	if getenv == nil {
		getenv = osGetenv
	}
	vars := MissingKeys(repo, getenv)
	if vars == nil {
		return ""
	}
	return NoKeysReason(t, KeyedScheme(repo), vars, r.Unit)
}

// MissingKeySchemes is the backends (KeyedScheme), sorted and once each, of
// those of repos whose keys this process's environment lacks: what a node
// tells the control plane, which words the reason itself.
func (r *Restic) MissingKeySchemes(repos []string) []string {
	getenv := r.Getenv
	if getenv == nil {
		getenv = osGetenv
	}
	var out []string
	for _, repo := range repos {
		if s := KeyedScheme(repo); s != "" && MissingKeys(repo, getenv) != nil && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
