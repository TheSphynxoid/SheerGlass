package store

import (
	"context"
	"sort"
	"testing"
)

// TestOwnedTablesListed: after migrating, every table with an org_id, app
// or app_id column is owned or an exception, every listed name is a table, and an
// owned table has the columns its entry names. A new table fails until it
// is classified.
func TestOwnedTablesListed(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(tables) == 0 {
		t.Fatal("no tables after migrating")
	}

	cols := map[string]map[string]bool{}
	for _, table := range tables {
		cols[table] = map[string]bool{}
		rows, err := s.db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			cols[table][c] = true
		}
		rows.Close()
	}

	for _, table := range tables {
		_, owned := OwnedTables[table]
		_, exception := ExceptionTables[table]
		if owned && exception {
			t.Errorf("table %s is both owned and an exception", table)
		}
		for _, c := range []string{"org_id", "app", "app_id"} {
			if cols[table][c] && !owned && !exception {
				t.Errorf("table %s has %s but is neither in OwnedTables nor in ExceptionTables: classify it", table, c)
			}
		}
	}
	var listed []string
	for name := range OwnedTables {
		listed = append(listed, name)
	}
	for name := range ExceptionTables {
		listed = append(listed, name)
	}
	sort.Strings(listed)
	for _, name := range listed {
		if cols[name] == nil {
			t.Errorf("%s is listed but is not a table", name)
		}
	}
	for name, o := range OwnedTables {
		if cols[name] == nil {
			continue
		}
		switch {
		case o.Through != "":
			if _, ok := OwnedTables[o.Through]; !ok || OwnedTables[o.Through].Through != "" {
				t.Errorf("%s is owned through %s, which is not an owned table with its own org_id", name, o.Through)
			}
		case !cols[name]["org_id"]:
			t.Errorf("owned table %s has no org_id column", name)
		}
		if o.AppCol != "" && !cols[name][o.AppCol] {
			t.Errorf("owned table %s has no app column %s", name, o.AppCol)
		}
		if o.ByID && o.AppCol == "" {
			t.Errorf("owned table %s is keyed by app id but names no column", name)
		}
	}
	for name, reason := range ExceptionTables {
		if reason == "" {
			t.Errorf("exception %s has no reason", name)
		}
	}
}
