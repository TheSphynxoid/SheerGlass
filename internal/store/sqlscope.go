package store

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
)

// The markers a scoped statement uses. The handle binds them itself; a
// caller's argument may not be named sg_anything, and a parameter named
// sg_anything must be one of these, exactly (lower case, with @).
const (
	markOrg    = "@sg_org"
	markAll    = "@sg_all"
	markApps   = "@sg_apps"
	markAppIDs = "@sg_app_ids"
	markNode   = "@sg_node"
	// markNodeOrgs is a node handle's granted organisations, a JSON array.
	markNodeOrgs = "@sg_node_orgs"
)

var markers = map[string]bool{markOrg: true, markAll: true, markApps: true, markAppIDs: true, markNode: true, markNodeOrgs: true}

// scopedMarkers are the markers a Scoped handle binds; nodeMarkers a
// NodeScoped handle's. A statement through one handle may use only its own.
var (
	scopedMarkers = map[string]bool{markOrg: true, markAll: true, markApps: true, markAppIDs: true}
	nodeMarkers   = map[string]bool{markNode: true, markNodeOrgs: true}
)

// NodeOrgPredicate is the organisation predicate a statement through a node
// handle holds, in place of "org_id = @sg_org", for each reference to an
// owned table: col (qualified, as "r.org_id", when the table is aliased) is
// one of the node's granted organisations.
func NodeOrgPredicate(col string) string {
	return col + " IN (SELECT value FROM json_each(" + markNodeOrgs + "))"
}

// AppPredicate is the predicate a statement must hold for each reference to
// an app-owned table read, updated or deleted through a scoped handle: col
// is the table's app column (qualified, as "s.app", when the table is
// aliased). Tables keyed by app id use AppIDPredicate.
func AppPredicate(col string) string {
	return "(" + markAll + " OR " + col + " IN (SELECT value FROM json_each(" + markApps + ")))"
}

// AppIDPredicate is AppPredicate for a table whose app column holds ids
// (apps.id, audit.app_id).
func AppIDPredicate(col string) string {
	return "(" + markAll + " OR " + col + " IN (SELECT value FROM json_each(" + markAppIDs + ")))"
}

type tokKind int

const (
	tWord  tokKind = iota // bare identifier or keyword
	tQuote                // quoted identifier ("x", `x`, [x])
	tParam                // @x :x $x ?NNN ?
	tStr                  // string literal (contents dropped)
	tNum
	tPunct
)

type sqlTok struct {
	kind tokKind
	text string // the identifier unquoted; a parameter as written; punctuation
}

func (t sqlTok) is(word string) bool { return t.kind == tWord && strings.EqualFold(t.text, word) }
func (t sqlTok) ident() bool         { return t.kind == tWord || t.kind == tQuote }
func (t sqlTok) punct(p string) bool { return t.kind == tPunct && t.text == p }
func (t sqlTok) param(p string) bool { return t.kind == tParam && t.text == p }

func identByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// sqlTokens splits q into tokens, dropping whitespace and comments. A
// string literal is one token whose contents are dropped, so a table name
// inside one is never read as a table.
func sqlTokens(q string) []sqlTok {
	var out []sqlTok
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < len(q) && q[i+1] == '-':
			for i < len(q) && q[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				i = len(q)
			} else {
				i += end + 4
			}
		case c == '\'':
			j := i + 1
			for j < len(q) {
				if q[j] == '\'' {
					if j+1 < len(q) && q[j+1] == '\'' {
						j += 2
						continue
					}
					break
				}
				j++
			}
			out = append(out, sqlTok{kind: tStr})
			i = j + 1
		case c == '"' || c == '`' || c == '[':
			closer := c
			if c == '[' {
				closer = ']'
			}
			var b strings.Builder
			j := i + 1
			for j < len(q) {
				if q[j] == closer {
					if closer != ']' && j+1 < len(q) && q[j+1] == closer {
						b.WriteByte(closer)
						j += 2
						continue
					}
					break
				}
				b.WriteByte(q[j])
				j++
			}
			out = append(out, sqlTok{kind: tQuote, text: b.String()})
			i = j + 1
		case c == '@' || c == ':' || c == '$' || c == '?':
			j := i + 1
			for j < len(q) && identByte(q[j]) {
				j++
			}
			if j == i+1 && c != '?' {
				out = append(out, sqlTok{kind: tPunct, text: string(c)})
				i++
				continue
			}
			out = append(out, sqlTok{kind: tParam, text: q[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < len(q) && (identByte(q[j]) || q[j] == '.') {
				j++
			}
			out = append(out, sqlTok{kind: tNum, text: q[i:j]})
			i = j
		case identByte(c):
			j := i + 1
			for j < len(q) && identByte(q[j]) {
				j++
			}
			out = append(out, sqlTok{kind: tWord, text: q[i:j]})
			i = j
		case c == '<' || c == '>' || c == '!' || c == '=' || c == '|':
			// Two-character operators stay one token, so "<>" is never "=".
			j := i + 1
			if j < len(q) && (q[j] == '=' || q[j] == '>' || q[j] == '|') {
				j++
			}
			out = append(out, sqlTok{kind: tPunct, text: q[i:j]})
			i = j
		default:
			out = append(out, sqlTok{kind: tPunct, text: string(c)})
			i++
		}
	}
	return out
}

// depths returns each token's parenthesis depth: a "(" and its ")" sit at
// the depth outside them, the tokens between one deeper.
func depths(toks []sqlTok) []int {
	d := make([]int, len(toks))
	level := 0
	for i, t := range toks {
		switch {
		case t.punct("("):
			d[i] = level
			level++
		case t.punct(")"):
			level--
			d[i] = level
		default:
			d[i] = level
		}
	}
	return d
}

// refKind is how a statement names a table.
type refKind int

const (
	refRead   refKind = iota // any other place: FROM, JOIN, a parenthesised table, DELETE FROM
	refUpdate                // UPDATE
	refInto                  // INTO: INSERT
)

type tableRef struct {
	name string // lower case
	kind refKind
	pos  int // the index of the name's token
}

// notAlias are the words that can follow a table and are not its alias.
var notAlias = map[string]bool{
	"where": true, "join": true, "left": true, "right": true, "inner": true, "outer": true,
	"cross": true, "natural": true, "full": true, "on": true, "using": true, "group": true,
	"order": true, "limit": true, "having": true, "window": true, "union": true,
	"except": true, "intersect": true, "returning": true, "set": true, "values": true,
	"indexed": true, "not": true, "as": true, "offset": true, "select": true, "from": true,
	"do": true, "default": true, "and": true, "or": true,
}

// schemaNames are the schema qualifiers a table can carry. A handle never
// attaches a database, so these are the only ones.
var schemaNames = map[string]bool{"main": true, "temp": true}

// insertColumns marks the tokens of every INSERT column list.
func insertColumns(toks []sqlTok) map[int]bool {
	cols := map[int]bool{}
	for i, t := range toks {
		if !t.is("into") {
			continue
		}
		j := i + 1
		if j+2 < len(toks) && toks[j+1].punct(".") {
			j += 2
		}
		j++ // the table
		if j < len(toks) && toks[j].punct("(") {
			for k := j + 1; k < len(toks) && !toks[k].punct(")"); k++ {
				cols[k] = true
			}
		}
	}
	return cols
}

// ownedRefs lists every reference to an owned table: any unqualified
// identifier (bare or quoted) equal to an owned table's name, wherever it
// sits (a FROM list, a parenthesised join, after INDEXED BY, in a
// subquery), and any table qualified by a schema name (main.specs). An
// identifier qualified by anything else (t.apps), used as a qualifier
// (specs.app), assigned or compared (apps = ...) or in an INSERT column
// list is a column, not a table. So a column named like an owned table
// must be qualified to be read through a handle.
func ownedRefs(toks []sqlTok) []tableRef {
	return refsTo(toks, func(name string) bool { _, ok := OwnedTables[name]; return ok })
}

// boxRefs lists every reference to a table of ExceptionTables, read as
// ownedRefs reads an owned table's.
func boxRefs(toks []sqlTok) []tableRef {
	return refsTo(toks, func(name string) bool { _, ok := ExceptionTables[name]; return ok })
}

// refsTo lists the references to the tables isTable names (in lower case),
// as ownedRefs describes.
func refsTo(toks []sqlTok, isTable func(string) bool) []tableRef {
	cols := insertColumns(toks)
	var refs []tableRef
	for i, t := range toks {
		if !t.ident() || cols[i] {
			continue
		}
		name := strings.ToLower(t.text)
		if !isTable(name) {
			continue
		}
		start := i // the first token of the (qualified) name
		if i > 0 && toks[i-1].punct(".") {
			if i < 2 || !toks[i-2].ident() || !schemaNames[strings.ToLower(toks[i-2].text)] {
				continue
			}
			start = i - 2
		}
		if i+1 < len(toks) && (toks[i+1].punct(".") || toks[i+1].punct("=")) {
			continue
		}
		kind := refRead
		switch p := start - 1; {
		case p >= 0 && toks[p].is("into"):
			kind = refInto
		case p >= 0 && toks[p].is("update"):
			kind = refUpdate
		case p >= 2 && toks[p-1].is("or") && toks[p-2].is("update"):
			kind = refUpdate
		}
		refs = append(refs, tableRef{name, kind, i})
	}
	return refs
}

// ownedTablesIn lists the owned tables q names (see ownedRefs), each once,
// in order.
func ownedTablesIn(q string) []string {
	var out []string
	for _, r := range ownedRefs(sqlTokens(q)) {
		if !slices.Contains(out, r.name) {
			out = append(out, r.name)
		}
	}
	return out
}

// countParam counts the uses of param p in toks.
func countParam(toks []sqlTok, p string) int {
	n := 0
	for _, t := range toks {
		if t.param(p) {
			n++
		}
	}
	return n
}

// statementCheck is what checkStatement found: the app values the
// statement's INSERTs write, and which app markers it uses.
type statementCheck struct {
	inserts []appWrite
	// orgs are the org_id values a node handle's INSERTs write (@org).
	orgs []string
	// usesApps, usesAppIDs: the statement uses @sg_apps or @sg_app_ids.
	usesApps, usesAppIDs bool
}

type appWrite struct {
	table string
	byID  bool
	value string
}

// tclParam reports whether q has a parameter (@x, :x, $x) directly
// followed by "(" or ":", anywhere, string literals included (failing
// closed).
func tclParam(q string) bool {
	for i := 0; i < len(q); i++ {
		if c := q[i]; c != '@' && c != ':' && c != '$' {
			continue
		}
		j := i + 1
		for j < len(q) && identByte(q[j]) {
			j++
		}
		if j > i+1 && j < len(q) && (q[j] == '(' || q[j] == ':') {
			return true
		}
	}
	return false
}

// statementStarts are the words a scoped statement may begin with.
var statementStarts = map[string]bool{"select": true, "insert": true, "update": true, "delete": true, "with": true, "values": true}

// checkStatement checks q and args for a handle that binds the org and
// app markers (node false) or the node and node-organisations markers
// (node true). It
// proves the markers are present in the narrow forms below, not that the
// statement is safe (see Scoped.Q). Its errors name a table, never an
// argument's value.
func checkStatement(q string, args []any, node bool) (statementCheck, error) {
	var sc statementCheck
	named := map[string]any{}
	seen := map[string]bool{}
	for _, a := range args {
		na, ok := a.(sql.NamedArg)
		if !ok {
			return sc, fmt.Errorf("%w: a scoped statement takes named arguments only", ErrUnscopedSQL)
		}
		if strings.HasPrefix(strings.ToLower(na.Name), "sg_") {
			return sc, fmt.Errorf("%w: an argument may not be named sg_*; the handle binds those", ErrUnscopedSQL)
		}
		// modernc binds the first argument of a name; refuse a second, or the
		// value checked here could differ from the value bound.
		if seen[strings.ToLower(na.Name)] {
			return sc, fmt.Errorf("%w: an argument name is given twice", ErrUnscopedSQL)
		}
		seen[strings.ToLower(na.Name)] = true
		named[na.Name] = na.Value
	}
	// SQLite stops at a NUL; the check would read past it.
	if strings.IndexByte(q, 0) >= 0 {
		return sc, fmt.Errorf("%w: a statement may not hold a NUL byte", ErrUnscopedSQL)
	}
	// SQLite reads a Tcl-style parameter (@x(...), $x::y) as one name up to
	// a ")" or a space; this tokenizer would not, and the two would see
	// different statements.
	if tclParam(q) {
		return sc, fmt.Errorf("%w: a parameter may not be followed by ( or :", ErrUnscopedSQL)
	}
	toks := sqlTokens(q)
	if len(toks) == 0 || toks[0].kind != tWord || !statementStarts[strings.ToLower(toks[0].text)] {
		return sc, fmt.Errorf("%w: a scoped statement is a SELECT, INSERT, UPDATE or DELETE", ErrUnscopedSQL)
	}
	for i, t := range toks {
		if t.punct(";") && i < len(toks)-1 {
			return sc, fmt.Errorf("%w: one statement at a time", ErrUnscopedSQL)
		}
		if t.kind == tParam {
			if strings.HasPrefix(t.text, "?") {
				return sc, fmt.Errorf("%w: a scoped statement uses named parameters only", ErrUnscopedSQL)
			}
			if strings.HasPrefix(strings.ToLower(t.text[1:]), "sg_") && !markers[t.text] {
				return sc, fmt.Errorf("%w: a parameter named sg_* must be one of the markers, as written in lower case with @", ErrUnscopedSQL)
			}
			if markers[t.text] && (node && !nodeMarkers[t.text] || !node && !scopedMarkers[t.text]) {
				return sc, fmt.Errorf("%w: %s is not bound by this handle", ErrUnscopedSQL, t.text)
			}
		}
	}
	for _, t := range toks {
		// The engine's own tables and table-valued functions (sqlite_dbpage
		// reads and writes raw pages of every organisation; dbstat,
		// sqlite_schema, pragma_*) are never a handle's business.
		if l := strings.ToLower(t.text); t.ident() && (strings.HasPrefix(l, "sqlite_") || strings.HasPrefix(l, "pragma_") || l == "dbstat") {
			return sc, fmt.Errorf("%w: a scoped statement may not name the engine's own tables (%s)", ErrUnscopedSQL, l)
		}
	}
	// The box's own tables (ExceptionTables: accounts, sessions, the node
	// ring's …) belong to no organisation's handle: the store's named
	// operations reach them, never a statement through a handle.
	if box := boxRefs(toks); len(box) > 0 {
		return sc, fmt.Errorf("%w: %s is not reached through a handle", ErrUnscopedSQL, box[0].name)
	}
	dep := depths(toks)
	refs := ownedRefs(toks)
	if len(refs) > 0 {
		// An outer join keeps every row of its right (RIGHT) or both (FULL)
		// sides, whatever its ON says: the markers there filter nothing.
		for _, t := range toks {
			if t.is("right") || t.is("full") {
				return sc, fmt.Errorf("%w: a RIGHT or FULL join on a statement naming %s", ErrUnscopedSQL, refs[0].name)
			}
		}
	}
	named2 := map[string]bool{}
	for _, r := range refs {
		named2[r.name] = true
	}
	writes := false
	for _, r := range refs {
		if r.kind != refRead {
			writes = true
		}
	}
	if writes {
		if err := refuseConflicts(toks, refs); err != nil {
			return sc, err
		}
	}
	needNode := false
	for _, r := range refs {
		o := OwnedTables[r.name]
		if o.Through != "" {
			if !named2[o.Through] {
				return sc, fmt.Errorf("%w: %s is reached through %s, which the statement must name", ErrUnscopedSQL, r.name, o.Through)
			}
			if r.kind != refRead {
				return sc, fmt.Errorf("%w: %s is written only by the store's named operations", ErrUnscopedSQL, r.name)
			}
			continue
		}
		needNode = node
		appCol := o.AppCol
		if node {
			appCol = "" // a node's work spans its organisation's apps
		}
		switch r.kind {
		case refInto:
			w, org, err := checkInsert(toks, dep, r, appCol, named, node)
			if err != nil {
				return sc, err
			}
			if node {
				sc.orgs = append(sc.orgs, org)
			}
			if appCol != "" {
				w.byID = o.ByID
				sc.inserts = append(sc.inserts, w)
			}
			continue
		case refUpdate:
			if err := checkAssignments(toks, dep, r, o.AppCol); err != nil {
				return sc, err
			}
		}
		if err := checkConjuncts(toks, dep, r, appCol, o.ByID, node); err != nil {
			return sc, err
		}
	}
	if needNode && countParam(toks, markNode) == 0 {
		return sc, fmt.Errorf("%w: %s needs %s", ErrUnscopedSQL, refs[0].name, markNode)
	}
	sc.usesApps = countParam(toks, markApps) > 0
	sc.usesAppIDs = countParam(toks, markAppIDs) > 0
	return sc, nil
}

// refuseConflicts refuses, on a statement that writes an owned table, the
// clauses that act on whichever row conflicts (another app's, another
// organisation's): REPLACE, OR REPLACE and ON CONFLICT.
func refuseConflicts(toks []sqlTok, refs []tableRef) error {
	table := refs[0].name
	for _, r := range refs {
		if r.kind != refRead {
			table = r.name
			break
		}
	}
	if toks[0].is("replace") {
		return fmt.Errorf("%w: REPLACE on %s", ErrUnscopedSQL, table)
	}
	for i := range toks {
		if i+1 < len(toks) && toks[i].is("or") && toks[i+1].is("replace") {
			return fmt.Errorf("%w: OR REPLACE on %s", ErrUnscopedSQL, table)
		}
		if i+1 < len(toks) && toks[i].is("on") && toks[i+1].is("conflict") {
			return fmt.Errorf("%w: ON CONFLICT on %s", ErrUnscopedSQL, table)
		}
	}
	return nil
}

// checkInsert checks an INSERT into an owned table: a column list, then
// VALUES tuples (no SELECT, no DEFAULT VALUES) in which the org_id slot is
// exactly @sg_org (through a node handle, node: exactly @org, a named
// argument holding a string, returned as org) and the app column's slot
// exactly @<appcol>, a named argument holding a string; then nothing, or
// RETURNING.
func checkInsert(toks []sqlTok, dep []int, r tableRef, appCol string, named map[string]any, node bool) (w appWrite, org string, err error) {
	w = appWrite{table: r.name}
	bad := func(why string) (appWrite, string, error) {
		return w, "", fmt.Errorf("%w: an INSERT into %s %s", ErrUnscopedSQL, r.name, why)
	}
	orgParam := markOrg
	if node {
		orgParam = "@org"
	}
	i := r.pos + 1
	if i >= len(toks) || !toks[i].punct("(") {
		return bad("needs a column list")
	}
	var cols []string
	for i++; i < len(toks) && !toks[i].punct(")"); i++ {
		switch {
		case toks[i].ident():
			cols = append(cols, strings.ToLower(toks[i].text))
		case toks[i].punct(","):
		default:
			return bad("has a malformed column list")
		}
	}
	i++
	orgAt, appAt := slices.Index(cols, "org_id"), -1
	if orgAt < 0 {
		return bad("must set org_id")
	}
	if appCol != "" {
		if appAt = slices.Index(cols, appCol); appAt < 0 {
			return bad("must set " + appCol)
		}
	}
	if i >= len(toks) || !toks[i].is("values") {
		return bad("takes VALUES, never a SELECT or DEFAULT VALUES")
	}
	i++
	for {
		if i >= len(toks) || !toks[i].punct("(") {
			return bad("has a malformed VALUES list")
		}
		d := dep[i]
		end := i + 1
		for end < len(toks) && !(toks[end].punct(")") && dep[end] == d) {
			end++
		}
		exprs := splitTop(toks, dep, i+1, end, d+1, ",")
		if len(exprs) != len(cols) {
			return bad("has a VALUES tuple that does not match its columns")
		}
		if e := exprs[orgAt]; len(e) != 1 || !e[0].param(orgParam) {
			return bad("must write org_id as " + orgParam)
		}
		if appAt >= 0 {
			if e := exprs[appAt]; len(e) != 1 || !e[0].param("@"+appCol) {
				return bad("must write " + appCol + " as @" + appCol)
			}
		}
		i = end + 1
		if i < len(toks) && toks[i].punct(",") {
			i++
			continue
		}
		break
	}
	if i < len(toks) && !toks[i].is("returning") && !(toks[i].punct(";") && i == len(toks)-1) {
		return bad("has something after its VALUES")
	}
	if appCol != "" {
		v, ok := named[appCol]
		if !ok {
			return w, "", fmt.Errorf("%w: a write to %s needs the named argument %s", ErrUnscopedSQL, r.name, appCol)
		}
		s, ok := v.(string)
		if !ok {
			return w, "", fmt.Errorf("%w: the argument %s of a write to %s must be a string", ErrUnscopedSQL, appCol, r.name)
		}
		w.value = s
	}
	if node {
		v, ok := named["org"]
		if !ok {
			return w, "", fmt.Errorf("%w: a node handle's write to %s needs the named argument org", ErrUnscopedSQL, r.name)
		}
		s, ok := v.(string)
		if !ok {
			return w, "", fmt.Errorf("%w: the argument org of a write to %s must be a string", ErrUnscopedSQL, r.name)
		}
		org = s
	}
	return w, org, nil
}

// splitTop splits toks[from:to] at sep tokens at depth d.
func splitTop(toks []sqlTok, dep []int, from, to, d int, sep string) [][]sqlTok {
	var out [][]sqlTok
	start := from
	for k := from; k < to; k++ {
		if dep[k] == d && (toks[k].punct(sep) || toks[k].is(sep)) {
			out = append(out, toks[start:k])
			start = k + 1
		}
	}
	return append(out, toks[start:to])
}

// checkAssignments refuses an UPDATE of an owned table that assigns its
// org_id or its app column, or assigns a row value.
func checkAssignments(toks []sqlTok, dep []int, r tableRef, appCol string) error {
	d := dep[r.pos]
	i := r.pos + 1
	for i < len(toks) && !(dep[i] == d && toks[i].is("set")) {
		i++
	}
	if i >= len(toks) {
		return fmt.Errorf("%w: an UPDATE of %s has no SET", ErrUnscopedSQL, r.name)
	}
	stop := map[string]bool{"where": true, "from": true, "returning": true, "order": true, "limit": true}
	target := true
	for k := i + 1; k < len(toks); k++ {
		if dep[k] < d || dep[k] == d && toks[k].kind == tWord && stop[strings.ToLower(toks[k].text)] {
			break
		}
		if dep[k] != d {
			continue
		}
		if target {
			if toks[k].punct("(") {
				return fmt.Errorf("%w: an UPDATE of %s assigns a row value", ErrUnscopedSQL, r.name)
			}
			if c := strings.ToLower(toks[k].text); toks[k].ident() && (c == "org_id" || appCol != "" && c == appCol) {
				return fmt.Errorf("%w: an UPDATE of %s may not assign %s", ErrUnscopedSQL, r.name, c)
			}
			target = false
		}
		if toks[k].punct(",") {
			target = true
		}
	}
	return nil
}

// clauseEnd are the words that end a WHERE or ON clause at its depth.
var clauseEnd = map[string]bool{
	"group": true, "order": true, "limit": true, "having": true, "window": true, "union": true,
	"except": true, "intersect": true, "returning": true, "join": true, "left": true, "right": true,
	"inner": true, "cross": true, "natural": true, "full": true, "where": true, "on": true, "set": true,
}

// clauseStop returns the end of the WHERE or ON clause starting at from,
// at depth d.
func clauseStop(toks []sqlTok, dep []int, from, d int) int {
	k := from
	for ; k < len(toks); k++ {
		if dep[k] < d {
			break
		}
		if dep[k] == d && (toks[k].punct(",") || toks[k].punct(";") || toks[k].kind == tWord && clauseEnd[strings.ToLower(toks[k].text)]) {
			break
		}
	}
	return k
}

// checkConjuncts requires, for the reference r, a conjunct
// "[q.]org_id = @sg_org" (through a node handle, node: the node predicate
// NodeOrgPredicate("[q.]org_id")) and (for an app table) the app predicate
// as a whole conjunct, both at the top level of r's own ON clause or of
// the WHERE of the statement r is in, joined by AND. An OR at that level
// is refused. q, when given, is r's alias, or its name when it has none.
func checkConjuncts(toks []sqlTok, dep []int, r tableRef, appCol string, byID, node bool) error {
	d := dep[r.pos]
	qual := r.name
	j := r.pos + 1
	if j < len(toks) && toks[j].is("as") {
		j++
	}
	if j < len(toks) && toks[j].ident() && !(toks[j].kind == tWord && notAlias[strings.ToLower(toks[j].text)]) {
		qual = strings.ToLower(toks[j].text)
		j++
	}
	type span struct{ from, to int }
	var clauses []span
	if j < len(toks) && toks[j].is("on") && dep[j] == d {
		clauses = append(clauses, span{j + 1, clauseStop(toks, dep, j+1, d)})
	}
	for k := r.pos + 1; k < len(toks); k++ {
		if dep[k] < d {
			break
		}
		if dep[k] != d || toks[k].kind != tWord {
			continue
		}
		w := strings.ToLower(toks[k].text)
		if w == "union" || w == "except" || w == "intersect" {
			break
		}
		if w == "where" {
			clauses = append(clauses, span{k + 1, clauseStop(toks, dep, k+1, d)})
			break
		}
	}
	marker := markApps
	if byID {
		marker = markAppIDs
	}
	org, app := false, appCol == ""
	for _, c := range clauses {
		for k := c.from; k < c.to; k++ {
			if dep[k] == d && toks[k].is("or") {
				return fmt.Errorf("%w: %s's WHERE or ON has an OR at its top level", ErrUnscopedSQL, r.name)
			}
		}
		for _, conj := range splitTop(toks, dep, c.from, c.to, d, "and") {
			if !node && isOrgConjunct(conj, qual) || node && isNodeOrgConjunct(conj, qual) {
				org = true
			}
			if appCol != "" && isAppConjunct(conj, qual, appCol, marker) {
				app = true
			}
		}
	}
	if !org && node {
		return fmt.Errorf("%w: %s needs %s in its WHERE or ON", ErrUnscopedSQL, r.name, NodeOrgPredicate("org_id"))
	}
	if !org {
		return fmt.Errorf("%w: %s needs org_id = %s in its WHERE or ON", ErrUnscopedSQL, r.name, markOrg)
	}
	if !app {
		pred := AppPredicate(appCol)
		if byID {
			pred = AppIDPredicate(appCol)
		}
		return fmt.Errorf("%w: %s needs the app predicate %s in its WHERE or ON", ErrUnscopedSQL, r.name, pred)
	}
	return nil
}

// column matches "[qual.]col" at the start of toks and returns the rest.
func column(toks []sqlTok, qual, col string) ([]sqlTok, bool) {
	if len(toks) >= 3 && toks[1].punct(".") {
		if !toks[0].ident() || !strings.EqualFold(toks[0].text, qual) {
			return nil, false
		}
		toks = toks[2:]
	}
	if len(toks) == 0 || !toks[0].ident() || !strings.EqualFold(toks[0].text, col) {
		return nil, false
	}
	return toks[1:], true
}

func isOrgConjunct(conj []sqlTok, qual string) bool {
	rest, ok := column(conj, qual, "org_id")
	return ok && len(rest) == 2 && (rest[0].punct("=") || rest[0].punct("==")) && rest[1].param(markOrg)
}

// isNodeOrgConjunct reports whether conj is exactly
// NodeOrgPredicate("[qual.]org_id").
func isNodeOrgConjunct(conj []sqlTok, qual string) bool {
	rest, ok := column(conj, qual, "org_id")
	return ok && inJSONEach(rest, markNodeOrgs)
}

// inJSONEach reports whether toks are exactly
// "IN (SELECT value FROM json_each(marker))".
func inJSONEach(toks []sqlTok, marker string) bool {
	want := []func(sqlTok) bool{
		func(t sqlTok) bool { return t.is("in") }, func(t sqlTok) bool { return t.punct("(") },
		func(t sqlTok) bool { return t.is("select") }, func(t sqlTok) bool { return t.is("value") },
		func(t sqlTok) bool { return t.is("from") }, func(t sqlTok) bool { return t.is("json_each") },
		func(t sqlTok) bool { return t.punct("(") }, func(t sqlTok) bool { return t.param(marker) },
		func(t sqlTok) bool { return t.punct(")") }, func(t sqlTok) bool { return t.punct(")") },
	}
	if len(toks) != len(want) {
		return false
	}
	for i, ok := range want {
		if !ok(toks[i]) {
			return false
		}
	}
	return true
}

func isAppConjunct(conj []sqlTok, qual, col, marker string) bool {
	if len(conj) < 4 || !conj[0].punct("(") || !conj[1].param(markAll) || !conj[2].is("or") {
		return false
	}
	rest, ok := column(conj[3:], qual, col)
	if !ok {
		return false
	}
	want := []func(sqlTok) bool{
		func(t sqlTok) bool { return t.is("in") }, func(t sqlTok) bool { return t.punct("(") },
		func(t sqlTok) bool { return t.is("select") }, func(t sqlTok) bool { return t.is("value") },
		func(t sqlTok) bool { return t.is("from") }, func(t sqlTok) bool { return t.is("json_each") },
		func(t sqlTok) bool { return t.punct("(") }, func(t sqlTok) bool { return t.param(marker) },
		func(t sqlTok) bool { return t.punct(")") }, func(t sqlTok) bool { return t.punct(")") },
		func(t sqlTok) bool { return t.punct(")") },
	}
	if len(rest) != len(want) {
		return false
	}
	for i, ok := range want {
		if !ok(rest[i]) {
			return false
		}
	}
	return true
}
