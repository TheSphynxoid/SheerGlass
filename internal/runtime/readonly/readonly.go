// Package readonly holds the checks of Runtime.ExportFrom, the one
// sanctioned exception to "touch only managed objects": reading a database
// in a container SheerGlass does not manage, for an import. The source must
// not be one of SheerGlass's own containers, and only the two read-only
// commands below run, by argv (never a shell). It imports nothing of
// SheerGlass, so the runtime, the agent's importer and the API share it.
package readonly

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ManagedPrefix starts the name of every container SheerGlass creates.
const ManagedPrefix = "sg-"

// PGOptions is the environment ExportFrom gives every command: the
// server makes each transaction of the session read-only, whatever the
// command asks for.
const PGOptions = "PGOPTIONS=-c default_transaction_read_only=on"

var (
	sourceNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	// NameRe is a database or role name: no flags, no conninfo strings.
	NameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$-]{0,62}$`)
)

// CheckSource refuses a source container name that is not a plain
// Docker name or that names a SheerGlass container (prefix "sg-").
func CheckSource(name string) error {
	if strings.HasPrefix(name, ManagedPrefix) {
		return fmt.Errorf("container %q is managed by SheerGlass; import reads only containers it does not manage", name)
	}
	if !sourceNameRe.MatchString(name) {
		return fmt.Errorf("container name %q must match %s", name, sourceNameRe)
	}
	return nil
}

// CheckCommand allows only the read-only commands an import needs:
//
//	pg_dump -Fc -U <user> <database>
//	psql [-X] [-q] [-A] [-t] [-z] -U <user> -d <database> -c <query>
//
// where names are plain identifiers and query is one SELECT with no psql
// meta-command (no backslash) and no second statement (no semicolon).
// Flags that write files (-f, -o, -L, ...) or anything else are refused.
func CheckCommand(cmd []string) error {
	if len(cmd) == 0 {
		return errors.New("empty command")
	}
	switch cmd[0] {
	case "pg_dump":
		return checkArgs(cmd, map[string]bool{"-Fc": true}, map[string]bool{"-U": true}, 1)
	case "psql":
		flags := map[string]bool{"-X": true, "-q": true, "-A": true, "-t": true, "-z": true}
		return checkArgs(cmd, flags, map[string]bool{"-U": true, "-d": true, "-c": true}, 0)
	}
	return fmt.Errorf("%q is not allowed (only pg_dump and psql run in a source)", cmd[0])
}

// checkArgs checks cmd[1:] against the allowed bare flags, flags taking a
// value, and the number of positional names. psql needs -c.
func checkArgs(cmd []string, bare, valued map[string]bool, positional int) error {
	refuse := func(why string) error { return fmt.Errorf("%s: %s", cmd[0], why) }
	seen := map[string]bool{}
	npos := 0
	for i := 1; i < len(cmd); i++ {
		a := cmd[i]
		switch {
		case bare[a]:
		case valued[a]:
			if i+1 >= len(cmd) {
				return refuse(a + " needs a value")
			}
			if seen[a] {
				return refuse(a + " given twice")
			}
			seen[a] = true
			i++
			v := cmd[i]
			if a == "-c" {
				if err := checkQuery(v); err != nil {
					return refuse(err.Error())
				}
			} else if !NameRe.MatchString(v) {
				return refuse(fmt.Sprintf("%s value %q must match %s", a, v, NameRe))
			}
		case strings.HasPrefix(a, "-"):
			return refuse(fmt.Sprintf("flag %q is not allowed", a))
		default:
			if !NameRe.MatchString(a) {
				return refuse(fmt.Sprintf("database %q must match %s", a, NameRe))
			}
			npos++
		}
	}
	if npos != positional {
		return refuse(fmt.Sprintf("want %d database argument(s), got %d", positional, npos))
	}
	if valued["-c"] && !seen["-c"] {
		return refuse("-c <query> is required")
	}
	return nil
}

// checkQuery allows a single SELECT without psql meta-commands.
func checkQuery(q string) error {
	switch {
	case !strings.HasPrefix(strings.ToUpper(q), "SELECT "):
		return errors.New("the query must be a SELECT")
	case strings.ContainsAny(q, `\;`):
		return errors.New("the query must be one statement without psql meta-commands")
	}
	return nil
}
