package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// DBQueryRequest is the body of POST /v1/apps/{app}/db/query: SQL to run in
// the postgres resource Resource of the app ("" for its only one), read-only
// unless Write.
type DBQueryRequest struct {
	Resource string `json:"resource,omitempty"`
	SQL      string `json:"sql"`
	Write    bool   `json:"write,omitempty"`
	Timeout  string `json:"timeout,omitempty"`
}

// maxQuerySQL bounds a query's text.
const maxQuerySQL = 64 << 10

// readOnlyOptions is in the PGOPTIONS of a query without Write: every
// transaction it begins is read-only. It keeps a mistake from writing; SQL
// that sets it back can still write as the owner (whoever holds
// secrets.read queries as the owner), so an agent's query is held whatever
// it says (dbQueryRule). Whoever has only db.read queries as the database's
// read-only role (readerSetup), which reads and nothing more.
const readOnlyOptions = "-c default_transaction_read_only=on"

// readerMinPostgres is the oldest postgres a query runs as the read-only
// role in: an older one's query needs secrets.read, and runs as the owner.
const readerMinPostgres = 14

// quietOptions keep a query's session out of the database's own log, which
// logs.read opens: no statement is logged (log_statement), none beside its
// error (log_min_error_statement) or its duration
// (log_min_duration_statement), and no message of the session at all
// (log_min_messages), as an error's text can quote the SQL's values. Only a
// superuser may set them: a session of the owner's sets them itself, the
// read-only role has them set on it (readerSetup). What another session or
// the server itself logs (a deadlock's report, a crashed process's
// statement) is not covered: docs/install.md says so.
const quietOptions = "-c log_statement=none -c log_min_error_statement=panic -c log_min_messages=panic -c log_min_duration_statement=-1"

// pgMajor is the major version of a resource's postgres version ("17.2":
// 17), 0 for one that can't be read.
func pgMajor(version string) int {
	major, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return 0
	}
	return n
}

// queryOptions is the PGOPTIONS of a query: quietOptions, read-only unless
// write, and its statements bounded by the run's timeout, so that the server
// cancels them before the run is stopped for its time: statement_timeout and
// idle_in_transaction_session_timeout end a little before it (a tenth of it,
// at most 30 s). On postgres 14 and newer the server also checks every
// second that psql is still there (client_connection_check_interval), so
// that a stopped run cancels its statement. A commit that went through
// before stays.
func queryOptions(write bool, timeout time.Duration, version string) string {
	opts := quietOptions + " " + timeOptions(timeout, version)
	if !write {
		opts += " " + readOnlyOptions
	}
	return opts
}

// timeOptions bound a session's statements by the run's timeout
// (queryOptions); a role that is no superuser may set them.
func timeOptions(timeout time.Duration, version string) string {
	margin := min(timeout/10, 30*time.Second)
	ms := max((timeout - margin).Milliseconds(), 1)
	opts := fmt.Sprintf("-c statement_timeout=%d -c idle_in_transaction_session_timeout=%d", ms, ms)
	if pgMajor(version) >= 14 {
		opts += " -c client_connection_check_interval=1000"
	}
	return opts
}

// readerOptions is the PGOPTIONS of the read-only role's session: its time,
// and read-only transactions (the role has that set on it too). The log
// settings are on the role, set by the owner (readerSetup).
func readerOptions(timeout time.Duration, version string) string {
	return timeOptions(timeout, version) + " " + readOnlyOptions
}

// hashAuditSQL is what a db.query entry's sql_fp is of.
const hashAuditSQL = "audit-sql"

// querySQLEnv is the variable a query's run gets its SQL in.
const querySQLEnv = "SG_QUERY_SQL"

// The variables of a read-only query's run beside the SQL: the read-only
// role's password, the owner's name, its session's options, the setup the
// owner runs first (readerSetup) and what it runs last (readerEnd). They wait sealed with the run's env
// until the node fetches it, as the SQL does. A query run whose env names
// queryReaderEnv ran as the read-only role (readerQuery).
const (
	queryReaderEnv       = "SG_QUERY_READER_PASSWORD"
	queryOwnerEnv        = "SG_QUERY_OWNER"
	queryOwnerOptionsEnv = "SG_QUERY_OWNER_OPTIONS"
	querySetupEnv        = "SG_QUERY_SETUP"
	queryEndEnv          = "SG_QUERY_END"
)

// readerQuery reports whether r is a database query that ran as the
// read-only role: what db.read may read. Any other query (one that may
// write, one from before v0.20.6, one of whoever holds secrets.read) ran as
// the owner: what secrets.read may read.
func readerQuery(r store.Run) bool {
	return r.QueryFP != "" && slices.Contains(r.EnvNames, queryReaderEnv)
}

// queryPerm is what reading query run r's output, command and fingerprint
// needs on its app.
func queryPerm(r store.Run) authz.Permission {
	if readerQuery(r) {
		return authz.DBRead
	}
	return authz.SecretsRead
}

// The markers the setup raises, and what the run says for each in their
// place: the server's error text is not shown. Each names what the owner
// changes; none names anything of the database.
const (
	setupOldMarker       = "sheerglass-old-postgres"
	setupCreateMarker    = "sheerglass-create-rights"
	setupDefinerMarker   = "sheerglass-definer-functions"
	setupUntrustedMarker = "sheerglass-untrusted-functions"
	setupWritableMarker  = "sheerglass-public-writes"
	setupOwnsMarker      = "sheerglass-role-owns"
	setupEventMarker     = "sheerglass-event-triggers"
	setupExtensionMarker = "sheerglass-extensions"
	setupOld             = "sheerglass: this database's postgres is older than 14: a query with only db.read needs postgres 14 or newer; nothing of the query ran"
	setupCreate          = "sheerglass: a role that is not the owner may create objects in this database (postgres 14 lets every role create in schema public), " +
		"so the read-only role could write there; nothing of the query ran. Take that right away as the owner first: " +
		"sheerglass db query <app> --write -- 'REVOKE CREATE ON SCHEMA public FROM PUBLIC'"
	setupDefiner = "sheerglass: this database has a function that runs as its owner (SECURITY DEFINER) which every role may run, or which a superuser owns " +
		"(an aggregate, a type or a cast reaches one without the right to run it), so the read-only role could act as that owner; nothing of the query ran. " +
		"Make it run as its caller, as the owner, first: sheerglass db query <app> --write -- 'ALTER FUNCTION <the function> SECURITY INVOKER'"
	setupUntrusted = "sheerglass: every role may run a function of this database in a language that is not trusted (plpython3u, plperlu, pltclu, " +
		"or C outside postgres's own extensions), so the read-only role could run code on the database's server; nothing of the query ran. " +
		"Take that right away as the owner first: sheerglass db query <app> --write -- 'REVOKE EXECUTE ON FUNCTION <the function> FROM PUBLIC'"
	setupWritable = "sheerglass: every role may write to a table or a sequence of this database (INSERT, UPDATE, DELETE or TRUNCATE, or a sequence's USAGE or UPDATE, granted to PUBLIC), " +
		"so the read-only role could write there; nothing of the query ran. Take that right away as the owner first: " +
		"sheerglass db query <app> --write -- 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON <the table> FROM PUBLIC'"
	setupOwns = "sheerglass: a session of the database's read-only role could not be ended, or the role owns something that is not temporary; nothing of the query ran. " +
		"End its sessions and drop what it owns, as the owner, first: sheerglass db query <app> --write -- 'DROP OWNED BY <the read-only role>'"
	setupEvent = "sheerglass: this database has an event trigger, whose function runs as its owner when the read-only role makes a temporary object; nothing of the query ran. " +
		"Take it away as the owner first: sheerglass db query <app> --write -- 'DROP EVENT TRIGGER <the trigger>'"
	setupExtension = "sheerglass: this database has an extension that postgres does not ship (its contrib), whose functions the read-only role could reach; nothing of the query ran. " +
		"Take it away as the owner first: sheerglass db query <app> --write -- 'DROP EXTENSION <the extension>'"
	setupFailed = "sheerglass: the database's read-only role could not be made ready; nothing of the query ran"
)

// shippedExtensions are the extensions postgres ships (its contrib, and
// plpgsql), the only ones a database the read-only role reads may have
// (setupExtensionMarker), whose C functions every role may run: their own
// grants keep what is dangerous to the superuser. Any other C (or internal)
// function every role may run refuses the setup (setupUntrustedMarker).
// Others (PostGIS, pgvector) wait until a resource runs an image that
// carries them.
var shippedExtensions = []string{
	"plpgsql",
	"adminpack", "amcheck", "autoinc", "bloom", "btree_gin", "btree_gist", "citext", "cube", "dblink", "dict_int", "dict_xsyn",
	"earthdistance", "file_fdw", "fuzzystrmatch", "hstore", "insert_username", "intagg", "intarray", "isn", "lo", "ltree",
	"moddatetime", "old_snapshot", "pageinspect", "pg_buffercache", "pg_freespacemap", "pg_prewarm", "pg_stat_statements",
	"pg_surgery", "pg_trgm", "pg_visibility", "pg_walinspect", "pgcrypto", "pgrowlocks", "pgstattuple", "postgres_fdw", "refint",
	"seg", "sslinfo", "tablefunc", "tcn", "tsm_system_rows", "tsm_system_time", "unaccent", "uuid-ossp", "xml2",
}

// The bounds the setup puts on the read-only role, which a role that is no
// superuser can't lift (temp_file_limit) or which hold unless the SQL
// lifts them (idle_session_timeout).
const (
	readerTempFileLimit = "1GB"
	readerIdleTimeout   = "60s"
)

// plainRole matches the names readerSetup takes (names.DBReader's).
var plainRole = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// readerSetup is the SQL the database's owner runs before each read-only
// query, its own statements resolved in pg_catalog alone and its locks
// waited for at most 10 s: it makes the read-only role role when it is not
// there, and sets it back to what it must be whatever was done to it since:
// a login with verifier as its password, no superuser, no CREATEDB,
// CREATEROLE, REPLICATION or BYPASSRLS, a small connection limit, a member of
// no role, read-only transactions, the quiet log settings (quietOptions), a
// search path without $user, a temp_file_limit and an idle_session_timeout
// as its only settings. With endLeftovers it first ends every session of the
// role, which no other read-only query of the app is using (DBQuery), and
// refuses (setupOwnsMarker) when one does not end. It then removes what the
// role made: its large objects, which outlive its sessions, and, by DROP
// OWNED, its temporary objects and every right granted to it; what it owns
// is never handed to another role (a temporary view of the owner's would
// read and write as a superuser), and anything it owns that is not a large
// object or temporary refuses the setup (setupOwnsMarker). It grants SELECT
// again on every table, view and sequence in every schema that is not
// postgres's own (its catalogs, pg_authid among them, keep their own grants;
// a foreign table is not given: its rows are another server's). It refuses,
// with a marker the run words, postgres older than 14 (setupOldMarker), and a
// database where what every role holds, or what runs without a right to run
// it, would let the role do more than read: create anything
// (setupCreateMarker), an event trigger (setupEventMarker), an extension
// postgres does not ship (setupExtensionMarker), a SECURITY DEFINER function
// every role may run or a superuser owns outside shippedExtensions
// (setupDefinerMarker), a function in an untrusted language every role may
// run, C outside shippedExtensions included (setupUntrustedMarker), or a
// right to write to a table or sequence (setupWritableMarker). The password
// is never in it: postgres keeps the verifier, and so it is set.
func readerSetup(role, verifier string, endLeftovers bool) (string, error) {
	if !plainRole.MatchString(role) {
		return "", fmt.Errorf("db query: role %q is not a plain name", role)
	}
	if !strings.HasPrefix(verifier, "SCRAM-SHA-256$") || strings.ContainsAny(verifier, "'\\\n") {
		return "", errors.New("db query: the role's verifier is not one")
	}
	r := `"` + role + `"`
	user := `n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\_%'`
	end := ""
	if endLeftovers {
		// A loop, not a WHERE: postgres may evaluate a WHERE's terms in any
		// order. And as the role itself, its memberships revoked: postgres
		// refuses the role to end any session but its own. A session that
		// ended by itself meanwhile is seen gone on a fresh snapshot.
		end = `
  SET LOCAL ROLE ` + r + `;
  FOR x IN SELECT a.pid FROM pg_stat_activity a WHERE a.usesysid = r AND a.pid <> pg_backend_pid() LOOP
    IF NOT pg_terminate_backend(x.pid, 5000) THEN
      PERFORM pg_stat_clear_snapshot();
      IF EXISTS (SELECT FROM pg_stat_activity a WHERE a.pid = x.pid AND a.usesysid = r) THEN
        RAISE EXCEPTION '` + setupOwnsMarker + `';
      END IF;
    END IF;
  END LOOP;
  RESET ROLE;`
	}
	shipped := "'" + strings.Join(shippedExtensions, "', '") + "'"
	ext := `EXISTS (SELECT FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid
          WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
            AND e.extname IN (` + shipped + `))`
	return `DO $sheerglass$
DECLARE
  r oid;
  x record;
BEGIN
  SET LOCAL search_path = pg_catalog, pg_temp;
  SET LOCAL lock_timeout = '10s';
  IF current_setting('server_version_num')::int < 140000 THEN
    RAISE EXCEPTION '` + setupOldMarker + `';
  END IF;
  BEGIN
    CREATE ROLE ` + r + `;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
  END;
  ALTER ROLE ` + r + ` WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 3
    VALID UNTIL 'infinity' PASSWORD '` + verifier + `';
  SELECT oid INTO r FROM pg_roles WHERE rolname = '` + role + `';
  FOR x IN SELECT g.rolname AS granted, w.rolname AS grantor FROM pg_auth_members m
      JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles w ON w.oid = m.grantor WHERE m.member = r LOOP
    EXECUTE format('REVOKE %I FROM ` + r + ` GRANTED BY %I', x.granted, x.grantor);
  END LOOP;` + end + `
  FOR x IN SELECT d.datname FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE s.setrole = r LOOP
    EXECUTE format('ALTER ROLE ` + r + ` IN DATABASE %I RESET ALL', x.datname);
  END LOOP;
  ALTER ROLE ` + r + ` RESET ALL;
  ALTER ROLE ` + r + ` SET default_transaction_read_only = on;
  ALTER ROLE ` + r + ` SET log_statement = 'none';
  ALTER ROLE ` + r + ` SET log_min_error_statement = 'panic';
  ALTER ROLE ` + r + ` SET log_min_messages = 'panic';
  ALTER ROLE ` + r + ` SET log_min_duration_statement = -1;
  ALTER ROLE ` + r + ` SET search_path = pg_catalog, public;
  ALTER ROLE ` + r + ` SET temp_file_limit = '` + readerTempFileLimit + `';
  ALTER ROLE ` + r + ` SET idle_session_timeout = '` + readerIdleTimeout + `';
  PERFORM lo_unlink(l.oid) FROM pg_largeobject_metadata l WHERE l.lomowner = r;
  IF EXISTS (SELECT FROM pg_shdepend d WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = r AND d.deptype = 'o'
      AND (d.dbid <> (SELECT oid FROM pg_database WHERE datname = current_database())
        OR COALESCE((pg_identify_object(d.classid, d.objid, 0)).schema, '') !~ '^pg_(toast_)?temp_')) THEN
    RAISE EXCEPTION '` + setupOwnsMarker + `';
  END IF;
  IF EXISTS (SELECT FROM pg_shdepend d WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = r
      AND d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
      AND NOT (d.deptype = 'a' AND d.objsubid = 0 AND (
        (d.classid = 'pg_class'::regclass AND EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.oid = d.objid AND ` + user + ` AND c.relkind IN ('r', 'p', 'v', 'm', 'S'))
          AND NOT EXISTS (SELECT FROM pg_class c, aclexplode(c.relacl) a
            WHERE c.oid = d.objid AND a.grantee = r AND (a.privilege_type <> 'SELECT' OR a.is_grantable)))
        OR (d.classid = 'pg_namespace'::regclass AND EXISTS (SELECT FROM pg_namespace n WHERE n.oid = d.objid AND ` + user + `)
          AND NOT EXISTS (SELECT FROM pg_namespace n, aclexplode(n.nspacl) a
            WHERE n.oid = d.objid AND a.grantee = r AND (a.privilege_type <> 'USAGE' OR a.is_grantable)))))) THEN
    DROP OWNED BY ` + r + `;
  END IF;
  IF has_database_privilege(r, current_database(), 'CREATE')
     OR EXISTS (SELECT FROM pg_namespace n WHERE has_schema_privilege(r, n.oid, 'CREATE')) THEN
    RAISE EXCEPTION '` + setupCreateMarker + `';
  END IF;
  IF EXISTS (SELECT FROM pg_event_trigger) THEN
    RAISE EXCEPTION '` + setupEventMarker + `';
  END IF;
  IF EXISTS (SELECT FROM pg_extension WHERE extname NOT IN (` + shipped + `)) THEN
    RAISE EXCEPTION '` + setupExtensionMarker + `';
  END IF;
  IF EXISTS (SELECT FROM pg_proc p JOIN pg_roles o ON o.oid = p.proowner
      WHERE p.prosecdef AND (has_function_privilege(r, p.oid, 'EXECUTE') OR (o.rolsuper AND NOT ` + ext + `))) THEN
    RAISE EXCEPTION '` + setupDefinerMarker + `';
  END IF;
  IF EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang
      WHERE NOT l.lanpltrusted AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND has_function_privilege(r, p.oid, 'EXECUTE')
        AND NOT (l.lanname IN ('c', 'internal') AND ` + ext + `)) THEN
    RAISE EXCEPTION '` + setupUntrustedMarker + `';
  END IF;
  IF EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE ` + user + ` AND (
      (c.relkind IN ('r', 'p', 'v', 'm', 'f') AND (has_table_privilege(r, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
        OR has_any_column_privilege(r, c.oid, 'INSERT, UPDATE')))
      OR (c.relkind = 'S' AND has_sequence_privilege(r, c.oid, 'USAGE, UPDATE')))) THEN
    RAISE EXCEPTION '` + setupWritableMarker + `';
  END IF;
  FOR x IN SELECT n.nspname FROM pg_namespace n WHERE ` + user + ` AND NOT has_schema_privilege(r, n.oid, 'USAGE') LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO ` + r + `', x.nspname);
  END LOOP;
  FOR x IN SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE ` + user + ` AND c.relkind IN ('r', 'p', 'v', 'm', 'S') AND NOT has_table_privilege(r, c.oid, 'SELECT') LOOP
    EXECUTE format('GRANT SELECT ON %s TO ` + r + `', x.oid::regclass);
  END LOOP;
END
$sheerglass$`, nil
}

// readerEnd is the SQL that ends, as the owner, the sessions of the read-
// only role role that came from the run's own container (its address, which
// a session can't change), and removes the large objects the role made: what
// the run does when psql ends, however it ends (readerScript). Another
// query's sessions are left be.
func readerEnd(role string) string {
	if !plainRole.MatchString(role) {
		return ""
	}
	return "SET ROLE \"" + role + "\"; SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = '" + role +
		"' AND pid <> pg_backend_pid() AND client_addr IS NOT DISTINCT FROM inet_client_addr(); " + unlinkLargeObjects(role)
}

// unlinkLargeObjects is the SQL that removes, as the owner, the large
// objects role made: they outlive its sessions.
func unlinkLargeObjects(role string) string {
	return "SELECT count(lo_unlink(l.oid)) FROM pg_largeobject_metadata l JOIN pg_roles o ON o.oid = l.lomowner WHERE o.rolname = '" + role + "'"
}

// readerEndAll is the SQL of the run that ends every session of the
// read-only role role, and removes its large objects, as the owner, after a read-only query's run was
// stopped or timed out (endReaderSessions): its container may have
// been killed before its own end ran.
func readerEndAll(role string) string {
	if !plainRole.MatchString(role) {
		return ""
	}
	return "SET ROLE \"" + role + "\"; SELECT count(pg_terminate_backend(pid, 5000)) FROM pg_stat_activity WHERE usename = '" + role + "' AND pid <> pg_backend_pid(); " + unlinkLargeObjects(role)
}

// setupTries is how often a read-only query's run tries the setup that
// failed for no reason it words: two queries at once race on the role's
// catalog rows.
const setupTries = 3

// readerScript is the command of a read-only query's run: the owner runs
// the setup (readerSetup) in a quiet session of its own, whose output is
// never shown (one of SheerGlass's sentences stands for a refusal), again
// up to setupTries times when it failed otherwise; then psql runs the SQL as
// the read-only role, with neither the owner's password (ownerSecret, the
// run's secret) nor the setup in its environment. When psql ends, or the run
// is stopped (SIGTERM, which the shell takes while it waits), the owner ends
// the role's sessions from this container (readerEnd, queryEndEnv), so none
// is left holding a lock or a snapshot; a container killed outright is
// covered by endReaderSessions.
func readerScript(ownerSecret string) string {
	return `set -u
owner_pw="$` + ownerSecret + `"
owner="$` + queryOwnerEnv + `"
owner_opts="$` + queryOwnerOptionsEnv + `"
end_sql="$` + queryEndEnv + `"
unset ` + ownerSecret + ` ` + queryOwnerEnv + ` ` + queryOwnerOptionsEnv + ` ` + queryEndEnv + `
tries=0
while :; do
	tries=$((tries + 1))
	if out=$(PGUSER="$owner" PGPASSWORD="$owner_pw" PGOPTIONS="$owner_opts" psql -X -q -v ON_ERROR_STOP=1 -c "$` + querySetupEnv + `" 2>&1); then
		break
	fi
	case "$out" in
	*` + setupOldMarker + `*) echo "` + setupOld + `" >&2; exit 3 ;;
	*` + setupCreateMarker + `*) echo "` + setupCreate + `" >&2; exit 3 ;;
	*` + setupDefinerMarker + `*) echo "` + setupDefiner + `" >&2; exit 3 ;;
	*` + setupUntrustedMarker + `*) echo "` + setupUntrusted + `" >&2; exit 3 ;;
	*` + setupWritableMarker + `*) echo "` + setupWritable + `" >&2; exit 3 ;;
	*` + setupOwnsMarker + `*) echo "` + setupOwns + `" >&2; exit 3 ;;
	*` + setupEventMarker + `*) echo "` + setupEvent + `" >&2; exit 3 ;;
	*` + setupExtensionMarker + `*) echo "` + setupExtension + `" >&2; exit 3 ;;
	esac
	if [ "$tries" -ge ` + strconv.Itoa(setupTries) + ` ]; then
		echo "` + setupFailed + `" >&2
		exit 3
	fi
	sleep 1
done
unset out ` + querySetupEnv + `
PGPASSWORD="$` + queryReaderEnv + `"
export PGPASSWORD
unset ` + queryReaderEnv + `
pid=
ended=
end_reader() {
	[ -n "$ended" ] && return
	ended=1
	[ -n "$pid" ] && kill "$pid" 2>/dev/null
	PGUSER="$owner" PGPASSWORD="$owner_pw" PGOPTIONS="$owner_opts" psql -X -q -At -c "$end_sql" >/dev/null 2>&1
}
trap 'end_reader; exit 143' TERM INT HUP
psql -X -v ON_ERROR_STOP=1 -c "$` + querySQLEnv + `" &
pid=$!
wait "$pid"
code=$?
end_reader
exit "$code"`
}

// refToResource finds a service's references to resources in its env.
var refToResource = regexp.MustCompile(`\$\{resources\.([^.}]+)`)

// queryResource is the postgres resource of sp that a query names (name ""
// for the only one) and a service that uses it: the run joins that service's
// networks, where the resource answers to its own name.
func queryResource(app string, sp *spec.App, name string) (rn, service string, r spec.Resource, err error) {
	var pg []string
	for _, k := range slices.Sorted(maps.Keys(sp.Resources)) {
		if sp.Resources[k].Postgres != "" {
			pg = append(pg, k)
		}
	}
	switch {
	case name != "":
		res, ok := sp.Resources[name]
		if !ok || res.Postgres == "" {
			return "", "", spec.Resource{}, serviceErr(KindNotFound, "app %q has no postgres resource %q", app, name)
		}
		rn = name
	case len(pg) == 1:
		rn = pg[0]
	case len(pg) == 0:
		return "", "", spec.Resource{}, serviceErr(KindNotFound, "app %q has no postgres resource", app)
	default:
		return "", "", spec.Resource{}, serviceErr(KindInvalid, "app %q has more than one postgres resource (%s): name one", app, strings.Join(pg, ", "))
	}
	services := slices.Sorted(maps.Keys(sp.Services))
	for _, sn := range services {
		s := sp.Services[sn]
		if slices.Contains(slices.Collect(maps.Values(s.Mounts)), rn) {
			return rn, sn, sp.Resources[rn], nil
		}
		for _, v := range s.Env {
			for _, m := range refToResource.FindAllStringSubmatch(v, -1) {
				if m[1] == rn {
					return rn, sn, sp.Resources[rn], nil
				}
			}
		}
	}
	if len(services) == 0 {
		return "", "", spec.Resource{}, serviceErr(KindConflict, "app %q has no service to run the query beside", app)
	}
	return rn, services[0], sp.Resources[rn], nil
}

// checkQuery refuses a query that can't run, and gives its run's timeout.
func checkQuery(req DBQueryRequest) error {
	switch {
	case strings.TrimSpace(req.SQL) == "":
		return serviceErr(KindInvalid, "the SQL is empty")
	case len(req.SQL) > maxQuerySQL:
		return serviceErr(KindInvalid, "the SQL is longer than %d bytes", maxQuerySQL)
	case strings.IndexByte(req.SQL, 0) >= 0:
		return serviceErr(KindInvalid, "the SQL holds a NUL byte")
	case metaCommand(req.SQL):
		return serviceErr(KindInvalid, "the SQL holds a psql command (a line that begins with a backslash): only SQL is run")
	}
	return nil
}

// metaCommand reports whether sql holds what could read as one of psql's
// backslash commands: a line whose first character, past spaces and
// comments, is a backslash. psql -c takes the whole text as one SQL
// statement for the server unless its very first character is a backslash,
// so no meta-command runs either way; this refuses one before anything is
// held or run, wherever it stands.
func metaCommand(sql string) bool {
	for _, line := range strings.Split(sql, "\n") {
		for {
			line = strings.TrimLeft(line, " \t\r\f\v")
			if rest, ok := strings.CutPrefix(line, "/*"); ok {
				_, after, closed := strings.Cut(rest, "*/")
				if !closed {
					break
				}
				line = after
				continue
			}
			break
		}
		if strings.HasPrefix(line, "\\") {
			return true
		}
	}
	return false
}

// sqlFingerprint is the keyed fingerprint of sql run in app (its id) of org:
// db.query's sql_fp, the run's query_fp, and what an agent's held query is
// audited by.
func (s *Service) sqlFingerprint(ctx context.Context, org, appID, sql string) (string, error) {
	k, err := s.st.HashKey(ctx)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal([]string{org, appID, sql})
	if err != nil {
		return "", err
	}
	return k.Hash(hashAuditSQL, string(b)), nil
}

// DBQuery runs SQL in one of the app's postgres resources: psql in a run
// (StartRun's machinery) of the resource's own postgres image, beside a
// service that uses it, on its networks and with nothing else of it: none
// of its env, none of its mounts. A query without Write needs db.read on
// the app. Whoever lacks secrets.read or deploy runs it, on postgres 14 and
// newer only, as the database's read-only role (readerSetup, readerScript),
// which the owner makes ready first in the same run: the role's password is
// SheerGlass's, kept in the vault's pseudo-app (readerPassword). Whoever
// holds secrets.read and deploy runs it as the owner, read-only by default
// (readOnlyOptions), which SQL can lift, as in v0.20.5 (queryAsReader). A
// query with Write needs secrets.read and deploy too and runs as the owner.
// The passwords come as variables of the run, never in its
// command or recorded env names; the session logs nothing of its SQL, and
// its statements end before the run's timeout (queryOptions). From a web
// session it needs a recent proof of its person (needProof). The SQL waits
// sealed in the run's pending env (querySQLEnv) until the node fetches it;
// the run (query_fp) and the audit entry db.query (sql_fp) keep its keyed
// fingerprint, never its text.
func (s *Service) DBQuery(ctx context.Context, a Actor, app string, req DBQueryRequest) (RunInfo, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "DBQuery"); err != nil {
		return RunInfo{}, err
	}
	if err := s.can(ctx, a, authz.DBRead, app); err != nil {
		return RunInfo{}, err
	}
	if req.Write {
		if err := s.can(ctx, a, authz.SecretsRead, app); err != nil {
			return RunInfo{}, err
		}
		if err := s.canRun(ctx, a, app); err != nil {
			return RunInfo{}, err
		}
	}
	if err := checkApp(app); err != nil {
		return RunInfo{}, err
	}
	sc, err := s.scope(ctx, a, authz.DBRead)
	if err != nil {
		return RunInfo{}, err
	}
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if err := checkQuery(req); err != nil {
		return RunInfo{}, err
	}
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if sp == nil {
		return RunInfo{}, s.noSpec(ctx, sc, app)
	}
	rn, service, res, err := queryResource(app, sp, req.Resource)
	if err != nil {
		return RunInfo{}, err
	}
	reader, err := s.queryAsReader(ctx, a, app, req.Write, res.Postgres)
	if err != nil {
		return RunInfo{}, err
	}
	id, err := sc.AppData(ctx, app)
	if err != nil {
		return RunInfo{}, err
	}
	if id.Name == "" {
		return RunInfo{}, serviceErr(KindConflict, "app %q has no database yet: deploy it first", app)
	}
	if err := s.needProof(ctx, a); err != nil {
		return RunInfo{}, err
	}
	pw := postgres.PasswordSecret(rn)
	// The SQL waits with the run's env, sealed, until the node fetches it,
	// and is then dropped (store.Run.PendingEnv): the record keeps its
	// fingerprint, never its text.
	timeout := spec.DefaultJobTimeout
	if req.Timeout != "" {
		d, err := time.ParseDuration(req.Timeout)
		if err != nil || d <= 0 {
			return RunInfo{}, serviceErr(KindInvalid, "timeout %q must be a positive duration like 30m or 2h", req.Timeout)
		}
		timeout = d
	}
	env := map[string]string{"PGHOST": rn, "PGPORT": postgres.Port, "PGUSER": id.Name, "PGDATABASE": id.Name, "PGAPPNAME": "sheerglass db query",
		querySQLEnv: req.SQL, "PGOPTIONS": queryOptions(req.Write, timeout, res.Postgres)}
	// The password comes as the secret's own variable; psql reads
	// PGPASSWORD. The SQL comes as a variable too, never part of the script.
	command := []string{"sh", "-c", `PGPASSWORD="$` + pw + `" exec psql -X -v ON_ERROR_STOP=1 -c "$` + querySQLEnv + `"`}
	if reader {
		role := names.DBReader(id.Org, id.Name)
		rpw, err := s.readerPassword(ctx, a.Org, id, rn)
		if err != nil {
			return RunInfo{}, err
		}
		verifier, err := postgres.SCRAMVerifier(rpw)
		if err != nil {
			return RunInfo{}, err
		}
		live, err := readerQueryUnderWay(ctx, sc, app)
		if err != nil {
			return RunInfo{}, err
		}
		setup, err := readerSetup(role, verifier, !live)
		if err != nil {
			return RunInfo{}, err
		}
		env["PGUSER"], env["PGOPTIONS"] = role, readerOptions(timeout, res.Postgres)
		env[queryOwnerEnv], env[queryOwnerOptionsEnv] = id.Name, quietOptions+" "+timeOptions(timeout, res.Postgres)
		env[querySetupEnv], env[queryReaderEnv], env[queryEndEnv] = setup, rpw, readerEnd(role)
		command = []string{"sh", "-c", readerScript(pw)}
	}
	run := RunRequest{Service: service, Image: postgres.Image(res.Postgres), Env: env, Secrets: []string{pw}, Timeout: req.Timeout, Command: command}
	fp, err := s.sqlFingerprint(ctx, a.Org, appID, req.SQL)
	if err != nil {
		return RunInfo{}, err
	}
	return s.startRun(ctx, a, app, run, runOpts{trigger: store.TriggerManual, queryFP: fp, query: true, inTx: func(tx *store.Store) error {
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "db.query", Target: app + "/" + rn, App: app,
			Data: map[string]any{"app": app, "resource": rn, "write": req.Write, "sql_fp": fp}})
		return err
	}})
}

// queryAsReader reports whether a's query of app, whose postgres is
// version, runs as the database's read-only role: a read-only query of
// whoever lacks secrets.read or deploy. Whoever holds both queries as in
// v0.20.5, whose query needed both, as the owner, read-only by default (the
// owner's ruling for a patch). Any other read-only query of postgres older
// than readerMinPostgres is refused, saying why. The caller
// checked db.read on app already.
func (s *Service) queryAsReader(ctx context.Context, a Actor, app string, write bool, version string) (bool, error) {
	if write {
		return false, nil
	}
	err := s.can(ctx, a, authz.SecretsRead, app)
	if err == nil {
		err = s.canRun(ctx, a, app)
	}
	if err == nil {
		return false, nil
	}
	if se := (*ServiceError)(nil); !errors.As(err, &se) || se.Kind != KindForbidden {
		return false, err
	}
	if pgMajor(version) < readerMinPostgres {
		return false, serviceErr(KindForbidden, "this database runs postgres %s; a query with only db.read needs postgres %d or newer", version, readerMinPostgres)
	}
	return true, nil
}

// readerRunsLooked is how many of an app's newest runs readerQueryUnderWay
// looks at: a query under way is among them unless the app started that many
// runs since, and then its session may be ended by the next setup, which
// the query then reports as its failure.
const readerRunsLooked = 200

// readerQueryUnderWay reports whether a read-only query of app runs as the
// read-only role now, or waits to: the next setup then leaves the role's
// sessions be, as one of them is that query's.
func readerQueryUnderWay(ctx context.Context, sc *store.Scoped, app string) (bool, error) {
	rs, err := sc.Runs(ctx, app, "", readerRunsLooked)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rs, func(r store.Run) bool { return readerQuery(r) && !runFinished(r.State) }), nil
}

// The read-only role's sessions after its query's run was stopped or timed
// out: the run's own end (readerEnd) may not have run, its
// container killed first. A short run of SheerGlass's then ends every
// session of the role, as the owner (readerEndAll), and prints nothing. It
// is audited as queryEndAction, by names alone; its own failure raises
// nothing and starts no other (it does not run as the role).
const (
	queryEndAction  = "db.query.end"
	queryEndTimeout = "1m"
)

// endReaderSessions starts the run that ends the sessions of the read-only
// role query run r of org ran as, when r ran as it (readerQuery). A failure
// is logged, never returned: the run that ended stays as it ended.
func (s *Service) endReaderSessions(ctx context.Context, org string, r store.Run) {
	if !readerQuery(r) {
		return
	}
	if err := s.startReaderEnd(ctx, org, r); err != nil {
		log.Printf("db query: the read-only role's sessions after run %s were not ended: %v", r.ID, err)
	}
}

// startReaderEnd starts endReaderSessions' run: beside the service the
// query ran beside, of the postgres resource whose password r was given,
// as the app's spec has it now.
func (s *Service) startReaderEnd(ctx context.Context, org string, r store.Run) error {
	sc := s.systemScope(org) // SheerGlass's own run, after a query its caller was checked for
	sp, err := storedApp(ctx, sc, r.App)
	if err != nil || sp == nil {
		return fmt.Errorf("the app's spec: %v", err)
	}
	rn := ""
	for _, k := range slices.Sorted(maps.Keys(sp.Resources)) {
		if sp.Resources[k].Postgres != "" && slices.Contains(r.SecretNames, postgres.PasswordSecret(k)) {
			rn = k
			break
		}
	}
	if rn == "" {
		return errors.New("the query's resource is no longer in the app's spec")
	}
	_, service, res, err := queryResource(r.App, sp, rn)
	if err != nil {
		return err
	}
	id, err := sc.AppData(ctx, r.App)
	if err != nil {
		return err
	}
	appID, err := readAppID(ctx, sc, r.App)
	if err != nil {
		return err
	}
	role := names.DBReader(id.Org, id.Name)
	sql := readerEndAll(role)
	timeout, _ := time.ParseDuration(queryEndTimeout)
	pw := postgres.PasswordSecret(rn)
	env := map[string]string{"PGHOST": rn, "PGPORT": postgres.Port, "PGUSER": id.Name, "PGDATABASE": id.Name, "PGAPPNAME": "sheerglass db query",
		querySQLEnv: sql, "PGOPTIONS": quietOptions + " " + timeOptions(timeout, res.Postgres)}
	command := []string{"sh", "-c", `PGPASSWORD="$` + pw + `" psql -X -q -At -v ON_ERROR_STOP=1 -c "$` + querySQLEnv + `" >/dev/null 2>&1`}
	fp, err := s.sqlFingerprint(ctx, org, appID, sql)
	if err != nil {
		return err
	}
	a := Actor{Org: org, Name: systemActor}
	run := RunRequest{Service: service, Image: postgres.Image(res.Postgres), Env: env, Secrets: []string{pw}, Timeout: queryEndTimeout, Command: command}
	_, err = s.startRun(ctx, a, r.App, run, runOpts{trigger: store.TriggerManual, queryFP: fp, query: true, system: true, inTx: func(tx *store.Store) error {
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: systemActor, Action: queryEndAction, Target: r.App + "/" + rn, App: r.App,
			Data: map[string]any{"app": r.App, "resource": rn, "run": r.ID, "role": role}})
		return err
	}})
	return err
}

// readerPassword is the password of the read-only role of resource rn of
// the app whose data identity is id, made the first time. It is kept in
// org's vault, in the pseudo-app postgres.ReaderApp, which only an
// all-apps handle reaches: the caller was checked on the app already.
func (s *Service) readerPassword(ctx context.Context, org string, id store.DataIdentity, rn string) (string, error) {
	pw, err := s.vault.Generate(ctx, s.systemScope(org), postgres.ReaderApp, postgres.ReaderSecret(id, rn), postgres.ReaderPasswordBytes)
	if err != nil {
		return "", fmt.Errorf("db query: the read-only role's password: %w", err)
	}
	return pw, nil
}

// handleDBQuery answers POST /v1/apps/{app}/db/query (Service.DBQuery) with
// the run it started.
func (s *Server) handleDBQuery(w http.ResponseWriter, r *http.Request, p principal) {
	var req DBQueryRequest
	if !readJSON(w, r, &req) {
		return
	}
	info, err := s.DBQuery(r.Context(), p.as(r.Context()), r.PathValue("app"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// dbQueryRule holds every query of an agent's, read-only or not: the
// summary shows the SQL as code (cut, as summaries are; the approval page
// shows the request whole) and how it runs: as the read-only role, as the
// owner read-only by default (postgres 13 and older), or as the owner and
// able to write. The audit log gets the SQL's fingerprint in its place
// (auditedSummary). What could never go through is refused at once, with
// DBQuery's own reason: a query that may write without secrets.read and
// deploy, a read-only one of postgres 13 and older without secrets.read.
func dbQueryRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	var body DBQueryRequest
	if !decodeBody(req, &body) {
		return Risk{}, nil
	}
	app := req.Path["app"]
	if err := checkApp(app); err != nil {
		return Risk{}, err
	}
	if err := checkQuery(body); err != nil {
		return Risk{}, err
	}
	if body.Write {
		if err := s.can(ctx, a, authz.SecretsRead, app); err != nil {
			return Risk{}, err
		}
		if err := s.canRun(ctx, a, app); err != nil {
			return Risk{}, err
		}
	}
	reader := false
	if name, version, ok := s.queryVersion(ctx, a, app, body.Resource); ok {
		r, err := s.queryAsReader(ctx, a, app, body.Write, version)
		if err != nil {
			return Risk{}, err
		}
		reader = r
		// The approval names the database the query runs in, also when
		// the app's only one goes unnamed.
		body.Resource = name
	}
	return Risk{Risky: true, Summary: querySummary(app, body, reader, codeUpTo(body.SQL, maxCodeImage))}, nil
}

// queryVersion is the name and postgres version of the resource a's query
// of app names (the app's only one when resource is ""), as a reads the
// app's spec; false when it can't be told (DBQuery then says why).
func (s *Service) queryVersion(ctx context.Context, a Actor, app, resource string) (string, string, bool) {
	sc, err := s.scope(ctx, a, authz.DBRead)
	if err != nil {
		return "", "", false
	}
	sp, err := storedApp(ctx, sc, app)
	if err != nil || sp == nil {
		return "", "", false
	}
	name, _, res, err := queryResource(app, sp, resource)
	if err != nil {
		return "", "", false
	}
	return name, res.Postgres, true
}

// readerWords is how a summary says a query runs as the read-only role;
// readerSummaryStart is how such a summary begins, before anything of the
// request.
const (
	readerWords        = "read-only, as a role that can only read,"
	readerSummaryStart = "run SQL " + readerWords + " in the database of "
)

// querySummary is what an agent's query does, with sql as it is shown;
// reader is whether it runs as the read-only role.
func querySummary(app string, body DBQueryRequest, reader bool, sql string) string {
	what := "read-only by default (SQL can lift this)"
	switch {
	case body.Write:
		what = "that may write"
	case reader:
		what = readerWords
	}
	where := code(app)
	if body.Resource != "" {
		where = codeIn(app, body.Resource)
	}
	return fmt.Sprintf("run SQL %s in the database of %s: %s", what, where, sql)
}
