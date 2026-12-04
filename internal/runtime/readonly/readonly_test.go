package readonly

import (
	"strings"
	"testing"
)

func TestCheckCommandAllows(t *testing.T) {
	for _, cmd := range [][]string{
		{"pg_dump", "-Fc", "-U", "galerie", "galerie"},
		{"psql", "-X", "-q", "-A", "-t", "-z", "-U", "galerie", "-d", "galerie", "-c", "SELECT 1"},
		{"psql", "-U", "app_user", "-d", "app-db", "-c", "select count(*) from information_schema.tables"},
	} {
		if err := CheckCommand(cmd); err != nil {
			t.Errorf("%q refused: %v", cmd, err)
		}
	}
}

func TestCheckCommandRefuses(t *testing.T) {
	for _, cmd := range [][]string{
		nil,
		{},
		{"sh", "-c", "pg_dump galerie"},
		{"/bin/sh", "-c", "rm -rf /"},
		{"pg_restore", "-d", "galerie"},
		{"rm", "-rf", "/var/lib/postgresql"},
		{"/usr/bin/pg_dump", "-Fc", "galerie"}, // only the bare program names
		{"pg_dump", "-Fc", "-f", "/tmp/out", "galerie"},  // writes a file in the source
		{"pg_dump", "-Fc", "--file=/tmp/out", "galerie"}, // likewise
		{"pg_dump", "-Fc", "-U", "galerie"},              // no database
		{"pg_dump", "-Fc", "-U", "galerie", "a", "b"},    // two databases
		{"pg_dump", "-Fc", "-U", "-f", "galerie"},        // a flag as a value
		{"pg_dump", "-Fc", "-U", "galerie", "host=evil dbname=x"},
		{"pg_dump", "-Fc", "-U"},
		{"psql", "-U", "galerie", "-d", "galerie"},                                     // no query
		{"psql", "-U", "galerie", "-d", "galerie", "-c", `\! rm -rf /`},                // shell escape
		{"psql", "-U", "galerie", "-d", "galerie", "-c", `SELECT 1 \g /tmp/x`},         // meta-command
		{"psql", "-U", "galerie", "-d", "galerie", "-c", "DROP TABLE users"},           // not a query
		{"psql", "-U", "galerie", "-d", "galerie", "-c", "SELECT 1; DROP TABLE users"}, // two statements
		{"psql", "-U", "galerie", "-d", "galerie", "-c", "SELECT 1", "-o", "/tmp/x"},   // output file
		{"psql", "-U", "galerie", "-d", "galerie", "-c", "SELECT 1", "-f", "/tmp/x"},   // script file
		{"psql", "-U", "galerie", "-d", "galerie", "-c", "SELECT 1", "-L", "/tmp/x"},   // log file
		{"psql", "-U", "galerie", "-d", "dbname=galerie host=evil", "-c", "SELECT 1"},  // conninfo
		{"psql", "-U", "galerie", "-d", "galerie", "-c", "SELECT 1", "extra"},
	} {
		if err := CheckCommand(cmd); err == nil {
			t.Errorf("%q allowed", cmd)
		}
	}
}

func TestCheckSource(t *testing.T) {
	for _, name := range []string{"galerie-postgres-1", "galerie_db", "db"} {
		if err := CheckSource(name); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	for _, name := range []string{"sg-galerie-db", "sg-x", "/sg-galerie-db", "", "-v", "a b"} {
		err := CheckSource(name)
		if err == nil {
			t.Errorf("%q allowed", name)
			continue
		}
		if strings.HasPrefix(name, "sg-") && !strings.Contains(err.Error(), "managed") {
			t.Errorf("%s: %v, want it to say SheerGlass manages it", name, err)
		}
	}
}
