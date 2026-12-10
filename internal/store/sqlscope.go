package store

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
)

// The markers a scoped statement uses. The handle binds them itself; a
// caller's argument may not be named sg_anything.
const (
	markOrg    = "@sg_org"
	markAll    = "@sg_all"
	markApps   = "@sg_apps"
	markAppIDs = "@sg_app_ids"
	markNode   = "@sg_node"
)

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
	text string // the identifier unquoted; a param lower-cased; punctuation
}

func (t sqlTok) is(word string) bool { return t.kind == tWord && strings.EqualFold(t.text, word) }
func (t sqlTok) ident() bool         { return t.kind == tWord || t.kind == tQuote }
func (t sqlTok) punct(p string) bool { return t.kind == tPunct && t.text == p }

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
			out = append(out, sqlTok{kind: tParam, text: strings.ToLower(q[i:j])})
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
		default:
			out = append(out, sqlTok{kind: tPunct, text: string(c)})
			i++
		}
	}
	return out
}

// refKind is how a statement names a table.
type refKind int

const (
	refRead   refKind = iota // FROM or JOIN: read, or the target of DELETE
	refUpdate                // UPDATE
	refInto                  // INTO: INSERT or REPLACE
)

type tableRef struct {
	name string // lower case
	kind refKind
	pos  int // the index of the name's token
}

// notAlias are the words that can follow a table in a FROM list and are
// not its alias.
var notAlias = map[string]bool{
	"where": true, "join": true, "left": true, "right": true, "inner": true, "outer": true,
	"cross": true, "natural": true, "full": true, "on": true, "using": true, "group": true,
	"order": true, "limit": true, "having": true, "window": true, "union": true,
	"except": true, "intersect": true, "returning": true, "set": true, "values": true,
	"indexed": true, "not": true, "as": true, "offset": true, "select": true, "from": true,
	"do": true,
}

// tableNameAt reads a table name at toks[i] (schema-qualified or not) and
// returns it lower-cased, the index of its token and the index after it;
// "" when there is none.
func tableNameAt(toks []sqlTok, i int) (name string, pos, next int) {
	if i >= len(toks) || !toks[i].ident() {
		return "", i, i
	}
	name, pos = toks[i].text, i
	i++
	if i+1 < len(toks) && toks[i].punct(".") && toks[i+1].ident() {
		name, pos = toks[i+1].text, i+1
		i += 2
	}
	return strings.ToLower(name), pos, i
}

// skipParens returns the index after the balanced parentheses opening at i.
func skipParens(toks []sqlTok, i int) int {
	depth := 0
	for ; i < len(toks); i++ {
		switch {
		case toks[i].punct("("):
			depth++
		case toks[i].punct(")"):
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return i
}

// tableRefs lists every table a statement names after FROM (with its comma
// list), JOIN, INTO and UPDATE, subqueries included. A table-valued
// function (json_each(...)) is not a table.
func tableRefs(toks []sqlTok) []tableRef {
	var refs []tableRef
	for i, t := range toks {
		switch {
		case t.is("into"):
			if name, pos, _ := tableNameAt(toks, i+1); name != "" {
				refs = append(refs, tableRef{name, refInto, pos})
			}
		case t.is("update"):
			j := i + 1
			if j < len(toks) && toks[j].is("or") {
				j += 2
			}
			if j < len(toks) && toks[j].is("set") { // ON CONFLICT DO UPDATE SET
				continue
			}
			if name, pos, _ := tableNameAt(toks, j); name != "" {
				refs = append(refs, tableRef{name, refUpdate, pos})
			}
		case t.is("join"):
			if name, pos, j := tableNameAt(toks, i+1); name != "" && !(j < len(toks) && toks[j].punct("(")) {
				refs = append(refs, tableRef{name, refRead, pos})
			}
		case t.is("from"):
			j := i + 1
			for j < len(toks) {
				if toks[j].punct("(") {
					j = skipParens(toks, j) // a subquery: its tokens are read on their own
				} else {
					name, pos, k := tableNameAt(toks, j)
					if name == "" {
						break
					}
					j = k
					if j < len(toks) && toks[j].punct("(") {
						j = skipParens(toks, j) // a table-valued function
					} else {
						refs = append(refs, tableRef{name, refRead, pos})
					}
				}
				if j < len(toks) && toks[j].is("as") {
					j++
				}
				if j < len(toks) && toks[j].ident() && !(toks[j].kind == tWord && notAlias[strings.ToLower(toks[j].text)]) {
					j++
				}
				if j < len(toks) && toks[j].punct(",") {
					j++
					continue
				}
				break
			}
		}
	}
	slices.SortStableFunc(refs, func(a, b tableRef) int { return a.pos - b.pos })
	return refs
}

// ownedTablesIn lists the owned tables q names after FROM, JOIN, INTO or
// UPDATE (case-insensitive, quoted or not), each once, in order.
func ownedTablesIn(q string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range tableRefs(sqlTokens(q)) {
		if _, ok := OwnedTables[r.name]; ok && !seen[r.name] {
			seen[r.name] = true
			out = append(out, r.name)
		}
	}
	return out
}

// countParam counts the uses of param p (lower case) in toks.
func countParam(toks []sqlTok, p string) int {
	n := 0
	for _, t := range toks {
		if t.kind == tParam && t.text == p {
			n++
		}
	}
	return n
}

// countPredicates counts the app predicates in toks whose column is col
// (bare or qualified) and whose set is marker.
func countPredicates(toks []sqlTok, col, marker string) int {
	n := 0
	for i := range toks {
		if matchPredicate(toks, i, col, marker) {
			n++
		}
	}
	return n
}

func matchPredicate(toks []sqlTok, i int, col, marker string) bool {
	at := func(k int) (sqlTok, bool) {
		if k < len(toks) {
			return toks[k], true
		}
		return sqlTok{}, false
	}
	expect := func(k int, ok func(sqlTok) bool) bool {
		t, has := at(k)
		return has && ok(t)
	}
	p := func(s string) func(sqlTok) bool { return func(t sqlTok) bool { return t.punct(s) } }
	w := func(s string) func(sqlTok) bool { return func(t sqlTok) bool { return t.is(s) } }
	param := func(s string) func(sqlTok) bool {
		return func(t sqlTok) bool { return t.kind == tParam && t.text == s }
	}
	k := i
	if !expect(k, p("(")) || !expect(k+1, param(markAll)) || !expect(k+2, w("or")) {
		return false
	}
	k += 3
	// [qualifier .] col
	if expect(k+1, p(".")) {
		if !expect(k, func(t sqlTok) bool { return t.ident() }) {
			return false
		}
		k += 2
	}
	if !expect(k, func(t sqlTok) bool { return t.ident() && strings.EqualFold(t.text, col) }) {
		return false
	}
	k++
	for _, want := range []func(sqlTok) bool{
		w("in"), p("("), w("select"), w("value"), w("from"), w("json_each"), p("("),
		param(marker), p(")"), p(")"), p(")"),
	} {
		if !expect(k, want) {
			return false
		}
		k++
	}
	return true
}

// statementCheck is what a scoped statement needs: refused outright, or the
// app values its INSERTs write, by table.
type statementCheck struct {
	inserts []appWrite
	// usesApps: the statement uses @sg_apps, so its names must be resolved.
	usesApps bool
}

type appWrite struct {
	table string
	byID  bool
	value string
}

// checkStatement checks q and args for a handle that binds the org and
// app markers (node false) or the org and node markers (node true). Its
// errors name a table, never an argument's value.
func checkStatement(q string, args []any, node bool) (statementCheck, error) {
	var sc statementCheck
	named := map[string]any{}
	for _, a := range args {
		na, ok := a.(sql.NamedArg)
		if !ok {
			return sc, fmt.Errorf("%w: a scoped statement takes named arguments only", ErrUnscopedSQL)
		}
		if strings.HasPrefix(strings.ToLower(na.Name), "sg_") {
			return sc, fmt.Errorf("%w: an argument may not be named sg_*; the handle binds those", ErrUnscopedSQL)
		}
		named[na.Name] = na.Value
	}
	toks := sqlTokens(q)
	for i, t := range toks {
		if t.punct(";") && i < len(toks)-1 {
			return sc, fmt.Errorf("%w: one statement at a time", ErrUnscopedSQL)
		}
		if t.kind == tParam && strings.HasPrefix(t.text, "?") {
			return sc, fmt.Errorf("%w: a scoped statement uses named parameters only", ErrUnscopedSQL)
		}
	}
	refs := tableRefs(toks)
	orgRefs := 0
	names := map[string]bool{}
	for _, r := range refs {
		names[r.name] = true
	}
	type key struct{ col, marker string }
	need := map[key]int{}
	needNode := false
	for _, r := range refs {
		o, ok := OwnedTables[r.name]
		if !ok {
			continue
		}
		if o.Through != "" {
			if !names[o.Through] {
				return sc, fmt.Errorf("%w: %s is reached through %s, which the statement must name", ErrUnscopedSQL, r.name, o.Through)
			}
		} else {
			orgRefs++
		}
		if node {
			needNode = true
			continue
		}
		if o.AppCol == "" {
			continue
		}
		marker := markApps
		if o.ByID {
			marker = markAppIDs
		}
		if r.kind == refInto {
			v, ok := named[o.AppCol]
			if !ok {
				return sc, fmt.Errorf("%w: a write to %s needs the named argument %s", ErrUnscopedSQL, r.name, o.AppCol)
			}
			s, ok := v.(string)
			if !ok {
				return sc, fmt.Errorf("%w: the argument %s of a write to %s must be a string", ErrUnscopedSQL, o.AppCol, r.name)
			}
			sc.inserts = append(sc.inserts, appWrite{table: r.name, byID: o.ByID, value: s})
			continue
		}
		need[key{o.AppCol, marker}]++
	}
	if orgRefs > 0 && countParam(toks, markOrg) < orgRefs {
		return sc, fmt.Errorf("%w: %s needs %s on every owned table it names", ErrUnscopedSQL, firstOwned(refs), markOrg)
	}
	if needNode && countParam(toks, markNode) == 0 {
		return sc, fmt.Errorf("%w: %s needs %s", ErrUnscopedSQL, firstOwned(refs), markNode)
	}
	for k, n := range need {
		if countPredicates(toks, k.col, k.marker) < n {
			table := ""
			for _, r := range refs {
				if o, ok := OwnedTables[r.name]; ok && o.AppCol == k.col && r.kind != refInto {
					table = r.name
					break
				}
			}
			pred := AppPredicate(k.col)
			if k.marker == markAppIDs {
				pred = AppIDPredicate(k.col)
			}
			return sc, fmt.Errorf("%w: %s needs the app predicate %s", ErrUnscopedSQL, table, pred)
		}
	}
	sc.usesApps = countParam(toks, markApps) > 0
	return sc, nil
}

func firstOwned(refs []tableRef) string {
	for _, r := range refs {
		if _, ok := OwnedTables[r.name]; ok {
			return r.name
		}
	}
	return "the statement"
}
