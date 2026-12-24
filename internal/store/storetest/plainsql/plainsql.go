// Package plainsql lets a test write and read encrypted columns with SQL, by
// the columns' names from before migration 0024 (specs.raw for
// specs.raw_enc): a test that plants a row the store's own methods would not
// make. Only tests import it. It imports nothing of the store, whose own
// tests use it too; storetest.Plain is the way in for everyone else.
package plainsql

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Column is an encrypted column (store.SealedColumn).
type Column struct {
	Table, Old, New, Org string
	Row                  []string
}

// Querier is store.Querier.
type Querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

// DB is a database in a transaction, with what encrypts and opens a value of
// a column's row.
type DB struct {
	Q       Querier
	Columns []Column
	Seal    func(c Column, org string, row []any, plain []byte) (any, error)
	Open    func(c Column, org string, row []any, sealed []byte) ([]byte, error)
}

// defaults is what a row got for a column its INSERT left out, where that
// was not empty.
var defaults = map[string]string{"deployments.warnings": "[]", "approval_holds.masked_request": "{}"}

var (
	insertRe = regexp.MustCompile(`(?is)^\s*(INSERT(?:\s+OR\s+\w+)?\s+INTO)\s+(\w+)\s*\(([^)]*)\)\s*((?:VALUES|SELECT)\b.*)$`)
	updateRe = regexp.MustCompile(`(?is)^\s*UPDATE\s+(\w+)\s+SET\s+(.*)$`)
	setRe    = regexp.MustCompile(`(?s)^\s*(\w+)\s*=(.*)$`)
)

func (d DB) columns(table string) []Column {
	var out []Column
	for _, c := range d.Columns {
		if strings.EqualFold(c.Table, table) && c.Old != "" {
			out = append(out, c)
		}
	}
	return out
}

// Exec runs q, an INSERT or an UPDATE that may name plain columns; anything
// else runs as it is. A WHERE, a SELECT or a new value can't use one.
func (d DB) Exec(ctx context.Context, q string, args ...any) error {
	if m := insertRe.FindStringSubmatch(q); m != nil && len(d.columns(m[2])) > 0 {
		return d.insert(ctx, m[1], m[2], m[3], m[4], args)
	}
	if m := updateRe.FindStringSubmatch(q); m != nil && len(d.columns(m[1])) > 0 {
		return d.update(ctx, m[1], m[2], args)
	}
	_, err := d.Q.ExecContext(ctx, q, args...)
	return err
}

func (d DB) insert(ctx context.Context, verb, table, names, values string, args []any) error {
	var cols []string
	for _, c := range strings.Split(names, ",") {
		cols = append(cols, strings.TrimSpace(c))
	}
	rows, err := d.read(ctx, `WITH v(`+strings.Join(cols, ",")+`) AS (`+values+`) SELECT * FROM v`, args)
	if err != nil {
		return err
	}
	for _, r := range rows {
		names := slices.Clone(cols)
		get := func(name string) any {
			if i := slices.Index(cols, name); i >= 0 {
				return r[i]
			}
			return nil
		}
		for _, c := range d.columns(table) {
			plain := []byte(defaults[c.Table+"."+c.Old])
			i := slices.Index(cols, c.Old)
			if i >= 0 {
				plain = toBytes(r[i])
			} else if slices.Contains(cols, c.New) {
				continue
			}
			sealed, err := d.seal(c, get, plain)
			if err != nil {
				return err
			}
			if i >= 0 {
				names[i], r[i] = c.New, sealed
			} else {
				names, r = append(names, c.New), append(r, sealed)
			}
		}
		if err := d.sealHashes(table, cols, get, &names, &r); err != nil {
			return err
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(names)), ",")
		if _, err := d.Q.ExecContext(ctx, verb+` `+table+`(`+strings.Join(names, ",")+`) VALUES(`+marks+`)`, r...); err != nil {
			return err
		}
	}
	return nil
}

// sealHashes moves an audit entry's hashes to old_hashes_enc, where migration
// 0024 and the audit log keep them (store.JoinHashes).
func (d DB) sealHashes(table string, cols []string, get func(string) any, names *[]string, r *[]any) error {
	h, p := slices.Index(cols, "hash"), slices.Index(cols, "prev_hash")
	if table != "audit" || h < 0 || p < 0 || len(toBytes((*r)[h])) == 0 {
		return nil
	}
	i := slices.IndexFunc(d.Columns, func(c Column) bool { return c.New == "old_hashes_enc" })
	sealed, err := d.seal(d.Columns[i], get, slices.Concat(toBytes((*r)[h]), []byte{0}, toBytes((*r)[p])))
	if err != nil {
		return err
	}
	(*r)[h], (*r)[p] = "", ""
	*names, *r = append(*names, "old_hashes_enc"), append(*r, sealed)
	return nil
}

func (d DB) update(ctx context.Context, table, rest string, args []any) error {
	set, where, _ := cutTop(rest, "WHERE")
	type item struct {
		name, expr string
		args       []any
	}
	var plain, other []item
	for _, s := range splitTop(set) {
		m := setRe.FindStringSubmatch(s)
		if m == nil {
			return fmt.Errorf("plainsql: can't read %q", s)
		}
		n := marks(m[2])
		if n > len(args) {
			return fmt.Errorf("plainsql: too few arguments")
		}
		it := item{m[1], m[2], args[:n]}
		args = args[n:]
		if slices.ContainsFunc(d.columns(table), func(c Column) bool { return c.Old == it.name }) {
			plain = append(plain, it)
		} else {
			other = append(other, it)
		}
	}
	if where == "" {
		where = "1"
	}
	// The rows, with the new values, before anything changes.
	q := `SELECT rowid`
	var qargs []any
	for _, it := range plain {
		q += `, (` + it.expr + `)`
		qargs = append(qargs, it.args...)
	}
	rows, err := d.read(ctx, q+` FROM `+table+` WHERE `+where, append(qargs, args...))
	if err != nil {
		return err
	}
	// A row that gets another key is encrypted again for it.
	rekeyed := slices.ContainsFunc(other, func(it item) bool {
		return slices.ContainsFunc(d.columns(table), func(c Column) bool { return c.Org == it.name || slices.Contains(c.Row, it.name) })
	})
	for _, r := range rows {
		var opened [][]byte
		if rekeyed {
			for _, c := range d.columns(table) {
				b, err := d.open(ctx, c, r[0])
				if err != nil {
					return err
				}
				opened = append(opened, b)
			}
		}
		var sets []string
		var sargs []any
		for _, it := range other {
			sets = append(sets, it.name+`=(`+it.expr+`)`)
			sargs = append(sargs, it.args...)
		}
		if len(sets) > 0 {
			if _, err := d.Q.ExecContext(ctx, `UPDATE `+table+` SET `+strings.Join(sets, ", ")+` WHERE rowid=?`, append(sargs, r[0])...); err != nil {
				return err
			}
		}
		for i, c := range d.columns(table) {
			at := slices.IndexFunc(plain, func(it item) bool { return it.name == c.Old })
			var text []byte
			switch {
			case at >= 0:
				text = toBytes(r[at+1])
			case rekeyed:
				text = opened[i]
			default:
				continue
			}
			key, err := d.key(ctx, c, r[0])
			if err != nil {
				return err
			}
			sealed, err := d.seal(c, key, text)
			if err != nil {
				return err
			}
			if _, err := d.Q.ExecContext(ctx, `UPDATE `+table+` SET `+c.New+`=? WHERE rowid=?`, sealed, r[0]); err != nil {
				return err
			}
		}
	}
	return nil
}

// open is the opened value of c in row rowid.
func (d DB) open(ctx context.Context, c Column, rowid any) ([]byte, error) {
	rows, err := d.read(ctx, `SELECT `+c.New+` FROM `+c.Table+` WHERE rowid=?`, []any{rowid})
	if err != nil {
		return nil, err
	}
	get, err := d.key(ctx, c, rowid)
	if err != nil {
		return nil, err
	}
	org, row := place(c, get)
	return d.Open(c, org, row, toBytes(rows[0][0]))
}

// Copy copies every table into dst, an empty database, with each plain column
// back under its old name and opened.
func (d DB) Copy(ctx context.Context, dst Querier) error {
	tables, err := d.read(ctx, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`, nil)
	if err != nil {
		return err
	}
	for _, t := range tables {
		table := fmt.Sprint(t[0])
		info, err := d.read(ctx, `SELECT name, type FROM pragma_table_info(?)`, []any{table})
		if err != nil {
			return err
		}
		var names, defs []string
		for _, c := range info {
			names = append(names, fmt.Sprint(c[0]))
			defs = append(defs, fmt.Sprintf("%s %s", c[0], c[1]))
		}
		plain := d.columns(table)
		for _, c := range plain {
			defs = append(defs, c.Old) // no type: the bytes as they are
		}
		if _, err := dst.ExecContext(ctx, `CREATE TABLE `+table+`(`+strings.Join(defs, ", ")+`)`); err != nil {
			return err
		}
		rows, err := d.read(ctx, `SELECT `+strings.Join(names, ", ")+` FROM `+table, nil)
		if err != nil {
			return err
		}
		for _, r := range rows {
			get := func(name string) any { return r[slices.Index(names, name)] }
			all := slices.Clone(r)
			for _, c := range plain {
				org, row := place(c, get)
				b, err := d.Open(c, org, row, toBytes(get(c.New)))
				switch {
				case err == nil:
				case table == "secrets": // a test may have damaged one on purpose
					b = []byte("(does not open)")
				default:
					return err
				}
				all = append(all, string(b))
			}
			if i := slices.Index(names, "old_hashes_enc"); table == "audit" && i >= 0 && r[i] != nil {
				// Where the hashes were before migration 0024.
				c := d.Columns[slices.IndexFunc(d.Columns, func(c Column) bool { return c.New == "old_hashes_enc" })]
				org, row := place(c, get)
				b, err := d.Open(c, org, row, toBytes(r[i]))
				if err != nil {
					return err
				}
				hash, prev, _ := strings.Cut(string(b), "\x00")
				all[slices.Index(names, "hash")], all[slices.Index(names, "prev_hash")] = hash, prev
			}
			marks := strings.TrimSuffix(strings.Repeat("?,", len(all)), ",")
			if _, err := dst.ExecContext(ctx, `INSERT INTO `+table+` VALUES(`+marks+`)`, all...); err != nil {
				return err
			}
		}
	}
	return nil
}

// Get is the opened values of a plain column (table.old) in the rows where
// selects, by rowid.
func (d DB) Get(ctx context.Context, table, old, where string, args ...any) ([]string, error) {
	for _, c := range d.columns(table) {
		if c.Old != old {
			continue
		}
		rows, err := d.read(ctx, `SELECT rowid, `+c.New+` FROM `+table+` WHERE `+where+` ORDER BY rowid`, args)
		if err != nil {
			return nil, err
		}
		out := []string{}
		for _, r := range rows {
			get, err := d.key(ctx, c, r[0])
			if err != nil {
				return nil, err
			}
			org, row := place(c, get)
			b, err := d.Open(c, org, row, toBytes(r[1]))
			if err != nil {
				return nil, err
			}
			out = append(out, string(b))
		}
		return out, nil
	}
	return nil, fmt.Errorf("plainsql: %s.%s is not a plain column's old name", table, old)
}

// key reads the key columns of row rowid.
func (d DB) key(ctx context.Context, c Column, rowid any) (func(string) any, error) {
	names := slices.Clone(c.Row)
	if c.Org != "" {
		names = append(names, c.Org)
	}
	rows, err := d.read(ctx, `SELECT `+strings.Join(names, ", ")+` FROM `+c.Table+` WHERE rowid=?`, []any{rowid})
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, fmt.Errorf("plainsql: %s has %d rows with one rowid", c.Table, len(rows))
	}
	return func(name string) any { return rows[0][slices.Index(names, name)] }, nil
}

func place(c Column, get func(string) any) (org string, row []any) {
	if c.Org != "" {
		org, _ = get(c.Org).(string)
	}
	for _, k := range c.Row {
		v := get(k)
		// As the column's affinity stores it: a number in text form is one.
		if s, ok := v.(string); ok && (k == "seq" || k == "version") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				v = n
			}
		}
		row = append(row, v)
	}
	return org, row
}

func (d DB) seal(c Column, get func(string) any, plain []byte) (any, error) {
	org, row := place(c, get)
	return d.Seal(c, org, row, plain)
}

func (d DB) read(ctx context.Context, q string, args []any) ([][]any, error) {
	rows, err := d.Q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("plainsql: %s: %w", q, err)
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out [][]any
	for rows.Next() {
		r := make([]any, len(names))
		dest := make([]any, len(names))
		for i := range r {
			dest[i] = &r[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func toBytes(v any) []byte {
	switch v := v.(type) {
	case nil:
		return nil
	case []byte:
		return v
	}
	return []byte(fmt.Sprint(v))
}

// walk calls fn for each byte of s outside quotes and parentheses; fn
// returns false to stop.
func walk(s string, deep bool, fn func(i int) bool) {
	depth, quoted := 0, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\'':
			quoted = !quoted
		case quoted:
		case s[i] == '(':
			depth++
		case s[i] == ')':
			depth--
		case depth == 0 || deep:
			if !fn(i) {
				return
			}
		}
	}
}

func marks(s string) int {
	n := 0
	walk(s, true, func(i int) bool {
		if s[i] == '?' {
			n++
		}
		return true
	})
	return n
}

func splitTop(s string) []string {
	var out []string
	from := 0
	walk(s, false, func(i int) bool {
		if s[i] == ',' {
			out, from = append(out, s[from:i]), i+1
		}
		return true
	})
	return append(out, s[from:])
}

// cutTop cuts s at word, outside quotes and parentheses.
func cutTop(s, word string) (before, after string, found bool) {
	at := -1
	walk(s, false, func(i int) bool {
		if i > 0 && i+len(word) < len(s) && strings.EqualFold(s[i:i+len(word)], word) &&
			strings.ContainsAny(s[i-1:i], " \t\n)'") && strings.ContainsAny(s[i+len(word):i+len(word)+1], " \t\n(") {
			at = i
			return false
		}
		return true
	})
	if at < 0 {
		return s, "", false
	}
	return s[:at], s[at+len(word):], true
}
