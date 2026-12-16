package store

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"

	"modernc.org/libc"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// driverName is the driver of every connection of this package: SQLite with
// what SheerGlass never uses switched off. Whoever can write the file can put a
// trigger or a view into it, once, which would go on changing what the server
// writes and reads.
const driverName = "sheerglass-sqlite"

func init() {
	d := &sqlite.Driver{}
	d.RegisterConnectionHook(harden)
	sql.Register(driverName, d)
}

// triggersForTest lets the triggers run that a test makes a write fail with.
var triggersForTest atomic.Bool

// TriggersForTest lets triggers run in the databases that the test opens from
// now on, and in those given: only tests have any. No production code calls it.
func TriggersForTest(t testing.TB, open ...*Store) {
	if !testing.Testing() {
		panic("store: TriggersForTest outside a test")
	}
	triggersForTest.Store(true)
	t.Cleanup(func() { triggersForTest.Store(false) })
	for _, s := range open {
		// The switch is a connection's, so the idle ones are closed.
		s.db.SetMaxIdleConns(0)
		s.db.SetMaxIdleConns(2)
	}
}

// unsyncedForTest: connections don't wait for the disk.
var unsyncedForTest atomic.Bool

// UnsyncedForTest has every database that is opened from now on in this test
// binary do without waiting for the disk (package storetest). DurableTx still
// waits. No production code calls it.
func UnsyncedForTest() {
	if !testing.Testing() {
		panic("store: UnsyncedForTest outside a test")
	}
	unsyncedForTest.Store(true)
}

// harden sets a new connection's switches. The driver has no public way to all
// of them, so this reads the connection's handle from it. Should a later driver
// keep it elsewhere, no database opens, which every test shows.
func harden(conn sqlite.ExecQuerierContext, _ string) error {
	v := reflect.ValueOf(conn)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("store: the SQLite driver's connection is a %T", conn)
	}
	h := v.Elem().FieldByName("db")
	if h.Kind() != reflect.Uintptr || h.Uint() == 0 {
		return fmt.Errorf("store: the SQLite driver's connection has no handle")
	}
	tls := libc.NewTLS()
	defer tls.Close()
	args := libc.Xmalloc(tls, 16)
	if args == 0 {
		return fmt.Errorf("store: no memory for a connection")
	}
	defer libc.Xfree(tls, args)
	for _, s := range []struct {
		op int32
		on bool
	}{
		{sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, triggersForTest.Load()},
		{sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, false},
		// No function with an effect in a CHECK, a default or an index.
		{sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, false},
		{sqlite3.SQLITE_DBCONFIG_DEFENSIVE, true},
	} {
		on := int32(0)
		if s.on {
			on = 1
		}
		if rc := sqlite3.Xsqlite3_db_config(tls, uintptr(h.Uint()), s.op, libc.VaList(args, on, uintptr(0))); rc != sqlite3.SQLITE_OK {
			return fmt.Errorf("store: set up a connection: SQLite's answer is %d", rc)
		}
	}
	if unsyncedForTest.Load() {
		// An error is left to the statement that comes next.
		_, _ = conn.ExecContext(context.Background(), `PRAGMA synchronous=OFF`, nil)
	}
	return nil
}
