package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// The database's schema is what the migrations make, and nothing else: no
// trigger, no view, and every table and index word for word. Whoever can write
// the file can change it, and so what is stored and what is found, without
// touching a row.

// SchemaChange is something in the schema that the migrations didn't make, or
// made and is gone or different.
type SchemaChange struct {
	Type, Name string // as sqlite_schema has them: table, index, trigger, view
	Table      string
	How        string // Added, Changed or Missing
	SQL        string // the text that made it, as it is in the database
}

// What SchemaChange.How says.
const (
	Added   = "added"
	Changed = "changed"
	Missing = "missing"
)

// String has the names quoted: whoever made them may have chosen them for the
// terminal they are shown in.
func (c SchemaChange) String() string {
	if c.Type == "table" || c.Table == "" {
		return fmt.Sprintf("%s %s: %s", Printed(c.Type), Printed(c.Name), c.How)
	}
	return fmt.Sprintf("%s %s on %s: %s", Printed(c.Type), Printed(c.Name), Printed(c.Table), c.How)
}

// plainName is a name that shows as what it is.
var plainName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$`)

// Printed is a name that came from the database, for a terminal or a log: as it
// is if it is a plain one, else quoted, and cut when it is long.
func Printed(name string) string {
	if plainName.MatchString(name) {
		return name
	}
	const most = 80
	if len(name) > most {
		return fmt.Sprintf("%q... (%d bytes)", strings.ToValidUTF8(name[:most], "?"), len(name))
	}
	return strconv.Quote(name)
}

// schemaObject is a row of sqlite_schema; sql has its blanks made even, and raw
// has it as it is.
type schemaObject struct{ typ, name, table, sql, raw string }

func (o schemaObject) is(m schemaObject) bool {
	o.raw, m.raw = "", ""
	return o == m
}

func readSchema(ctx context.Context, q Querier) (map[string]schemaObject, error) {
	rows, err := q.QueryContext(ctx, `SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_schema`)
	if err != nil {
		return nil, fmt.Errorf("store: read the database's schema: %w", err)
	}
	defer rows.Close()
	out := map[string]schemaObject{}
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.typ, &o.name, &o.table, &o.sql); err != nil {
			return nil, err
		}
		if o.typ == "table" && strings.HasPrefix(o.name, "sqlite_stat") {
			continue // ANALYZE's figures, which change no answer
		}
		o.raw, o.sql = o.sql, strings.Join(strings.Fields(o.sql), " ")
		out[o.typ+" "+o.name] = o
	}
	return out, rows.Err()
}

// SchemaText is the hash of the schema's text, as it is in the database: word for
// word, whatever the migrations would make.
func (s *Store) SchemaText(ctx context.Context) (string, error) {
	have, err := readSchema(ctx, s.q)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(have)) {
		o := have[k]
		fmt.Fprintf(h, "%q %q %q %q\n", o.typ, o.name, o.table, o.raw)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// OpenedSchema is SchemaText as it was when this process opened the database,
// before any migration, and after them. "" is one that could not be read.
func (s *Store) OpenedSchema() (before, after string) { return s.ring.schemaBefore, s.ring.schemaAfter }

// noteSchema sets to to the present SchemaText. A schema that can't be read is
// SchemaChanges' to report.
func (s *Store) noteSchema(ctx context.Context, to *string) {
	text, err := s.SchemaText(ctx)
	if err != nil {
		text = ""
	}
	*to = text
}

// madeSchemas is the schema that each list of migrations makes, by its hash.
// Outside tests there is one.
var madeSchemas sync.Map

// madeSchema is the schema that this build's migrations make, from running them
// once on an empty database in memory.
func madeSchema(ctx context.Context) (map[string]schemaObject, error) {
	files, err := migrationFiles()
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	for _, m := range files {
		b, err := migrationFS.ReadFile("migrations/" + m.name)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(h, "%s %d\n", m.name, len(b))
		h.Write(b)
	}
	key := [sha256.Size]byte(h.Sum(nil))
	if v, ok := madeSchemas.Load(key); ok {
		return v.(map[string]schemaObject), nil
	}
	migs, err := loadMigrations()
	if err != nil {
		return nil, err
	}
	o := Options{Master: bytes.Repeat([]byte{1}, atrest.KeySize)} // it keeps no secret
	ring, err := newKeyring(o)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(driverName, ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // each connection has a database of its own
	if err := (&Store{db: db, q: db, ring: ring}).migrate(context.WithoutCancel(ctx), migs, o); err != nil {
		return nil, fmt.Errorf("store: make the schema to compare with: %w", err)
	}
	made, err := readSchema(ctx, db)
	if err != nil {
		return nil, err
	}
	madeSchemas.Store(key, made)
	return made, nil
}

// SchemaChanges compares the whole schema with the one the migrations make.
func (s *Store) SchemaChanges(ctx context.Context) ([]SchemaChange, error) {
	made, err := madeSchema(ctx)
	if err != nil {
		return nil, err
	}
	have, err := readSchema(ctx, s.q)
	if err != nil {
		return nil, err
	}
	var out []SchemaChange
	for _, k := range slices.Sorted(maps.Keys(have)) {
		o := have[k]
		switch m, ok := made[k]; {
		case !ok:
			out = append(out, SchemaChange{o.typ, o.name, o.table, Added, o.raw})
		case !o.is(m):
			out = append(out, SchemaChange{o.typ, o.name, o.table, Changed, o.raw})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(made)) {
		if _, ok := have[k]; !ok {
			out = append(out, SchemaChange{made[k].typ, made[k].name, made[k].table, Missing, ""})
		}
	}
	return out, nil
}

// logSchemaChanges names what is foreign in a database that was just opened. It
// stops nothing: the audit check reports it until a person decides.
func (s *Store) logSchemaChanges(ctx context.Context) {
	changes, err := s.SchemaChanges(ctx)
	if err != nil {
		log.Printf("sheerglassd: the database's schema could not be compared with SheerGlass's own: %v", err)
	}
	for _, c := range changes[:min(len(changes), 10)] {
		log.Printf("sheerglassd: WARNING: the database is not as SheerGlass made it: %v", c)
	}
}

// Schema is SchemaChanges for the handle's transaction, for a caller that asks
// often: mark is what it got last time, and while the schema's outline is the
// same, nothing more is read. The outline has more than SQLite's own counter,
// which can be set back.
func (sc *Scoped) Schema(ctx context.Context, mark string) (now string, changes []SchemaChange, err error) {
	var version, n, pages, length int64
	if err := sc.st.q.QueryRowContext(ctx, `SELECT (SELECT schema_version FROM pragma_schema_version), COUNT(*), SUM(rootpage), SUM(length(sql)) FROM sqlite_schema`).
		Scan(&version, &n, &pages, &length); err != nil {
		return "", nil, fmt.Errorf("store: read the database's schema: %w", err)
	}
	now = fmt.Sprint(version, n, pages, length)
	if now == mark {
		return now, nil, nil
	}
	changes, err = sc.st.SchemaChanges(ctx)
	return now, changes, err
}

// IndexesFit reports whether each index of the audit log's tables has exactly
// the rows of its table. One that leaves rows out hides them from whoever asks
// by it, and its text doesn't tell.
func (s *Store) IndexesFit(ctx context.Context) (bool, error) {
	for _, table := range []string{"audit", "audit_heads", "audit_epochs"} {
		var said string
		if err := s.q.QueryRowContext(ctx, `SELECT integrity_check FROM pragma_integrity_check(?) LIMIT 1`, table).Scan(&said); err != nil {
			return false, fmt.Errorf("store: check the indexes of %s: %w", table, err)
		}
		if said != "ok" {
			return false, nil
		}
	}
	return true, nil
}

// ErrSchemaChanged is a table that is not as the migrations made it. Nothing
// here can put that right without losing what is in it.
var ErrSchemaChanged = errors.New("store: a table is not as SheerGlass made it; put a backup of the database back")

// RestoreSchema takes out of the database what the migrations didn't make, and
// makes its indexes anew, in the caller's transaction. Whoever calls it has
// shown a person what that is.
func (s *Store) RestoreSchema(ctx context.Context) error {
	changes, err := s.SchemaChanges(ctx)
	if err != nil {
		return err
	}
	made, err := madeSchema(ctx)
	if err != nil {
		return err
	}
	// Triggers and views first: they can stand in the way of the rest.
	order := map[string]int{"trigger": 0, "view": 1, "index": 2, "table": 3}
	slices.SortStableFunc(changes, func(a, b SchemaChange) int { return order[a.Type] - order[b.Type] })
	for _, c := range changes {
		if c.Type == "table" && c.How != Added {
			return fmt.Errorf("%w (%s)", ErrSchemaChanged, Printed(c.Name))
		}
		if c.How == Missing {
			continue
		}
		if _, err := s.q.ExecContext(ctx, `DROP `+c.Type+` "`+strings.ReplaceAll(c.Name, `"`, `""`)+`"`); err != nil {
			return fmt.Errorf("store: remove the %s %s: %w", Printed(c.Type), Printed(c.Name), err)
		}
	}
	for _, c := range changes {
		if c.Type != "index" || c.How == Added {
			continue
		}
		if _, err := s.q.ExecContext(ctx, made["index "+c.Name].sql); err != nil {
			return fmt.Errorf("store: make the index %s: %w", c.Name, err)
		}
	}
	for _, table := range []string{"audit", "audit_heads", "audit_epochs"} {
		if _, err := s.q.ExecContext(ctx, `REINDEX `+table); err != nil {
			return fmt.Errorf("store: make the indexes of %s anew: %w", table, err)
		}
	}
	if changes, err = s.SchemaChanges(ctx); err == nil && len(changes) > 0 {
		err = fmt.Errorf("store: %v is still there", changes[0])
	}
	return err
}
