package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// goStep is the part of a migration that SQL can't do. It runs in the
// migration's transaction, between the SQL before its marker and the SQL
// after it: an error undoes all three. It works through tx alone (another
// connection would wait for this very transaction), closes every result it
// reads (the SQL after it alters tables), and never commits or rolls back.
// o.Progress is always set. Its errors name places, never values.
type goStep func(ctx context.Context, tx *sql.Tx, o Options) error

// goSteps is the steps by name. A migration's file runs one with the line
//
//	-- sheerglass:go <name>
//
// and each step here belongs to a file.
var goSteps = map[string]goStep{}

var (
	goStepLine = regexp.MustCompile(`(?m)^-- sheerglass:go ([a-z0-9_]+)\r?$`)
	// goStepHint is anything that may be meant as a marker. SQLite takes a
	// misspelt one for a comment, and the file's SQL would then drop what
	// the step was to convert.
	goStepHint = regexp.MustCompile(`(?i)sheerglass:go`)
)

// migrationBody is a migration's file: its SQL, or, with a step, the SQL
// before and after it.
type migrationBody struct {
	before, after string
	step          string // "" for none
}

func parseMigration(name, body string) (migrationBody, error) {
	hints := len(goStepHint.FindAllStringIndex(body, -1))
	if hints == 0 {
		return migrationBody{before: body}, nil
	}
	m := goStepLine.FindStringSubmatchIndex(body)
	if hints > 1 || m == nil {
		return migrationBody{}, fmt.Errorf("store: migration %s: want one line `-- sheerglass:go <step>`, spelled exactly so", name)
	}
	b := migrationBody{before: body[:m[0]], step: body[m[2]:m[3]], after: body[m[1]:]}
	if goSteps[b.step] == nil {
		return migrationBody{}, fmt.Errorf("store: migration %s: this program has no Go step %q", name, b.step)
	}
	return b, nil
}

type loadedMigration struct {
	migration
	body migrationBody
}

// loadMigrations reads every migration this build knows, oldest first, and
// checks that each Go step has its marker and each marker its step.
func loadMigrations() ([]loadedMigration, error) {
	migs, err := migrationFiles()
	if err != nil {
		return nil, err
	}
	var out []loadedMigration
	var used []string
	for _, m := range migs {
		raw, err := fs.ReadFile(migrationFS, "migrations/"+m.name)
		if err != nil {
			return nil, err
		}
		b, err := parseMigration(m.name, string(raw))
		if err != nil {
			return nil, err
		}
		if b.step != "" {
			used = append(used, b.step)
		}
		out = append(out, loadedMigration{m, b})
	}
	for name := range goSteps {
		if !slices.Contains(used, name) {
			return nil, fmt.Errorf("store: no migration names the Go step %q", name)
		}
	}
	return out, nil
}

// run runs the migration's SQL and its step on tx, a transaction's store.
func (b migrationBody) run(ctx context.Context, tx *Store, o Options) error {
	if _, err := tx.q.ExecContext(ctx, b.before); err != nil {
		return err
	}
	if b.step == "" {
		return nil
	}
	sqlTx, ok := tx.q.(*sql.Tx)
	if !ok {
		return errors.New("a Go step runs only in a transaction")
	}
	if o.Progress == nil {
		o.Progress = func(string, int64, int64) {}
	}
	if err := goSteps[b.step](ctx, sqlTx, o); err != nil {
		return fmt.Errorf("Go step %s: %w", b.step, err)
	}
	if strings.TrimSpace(b.after) == "" {
		return nil
	}
	_, err := tx.q.ExecContext(ctx, b.after)
	return err
}
