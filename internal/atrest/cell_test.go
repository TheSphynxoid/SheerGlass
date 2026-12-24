package atrest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

var (
	_ driver.Valuer = Sealed{}
	_ sql.Scanner   = (*Sealed)(nil)
)

// testSecret is a made-up key: the bytes 0 to 31.
func testSecret() []byte {
	b := make([]byte, KeySize)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

var testID = KeyID{1, 2, 3, 4, 5, 6, 7, 8}

func testKey(t *testing.T) Key {
	t.Helper()
	k, err := NewKey(testID, testSecret())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testPlace() Place {
	return Place{Table: "runs", Column: "output_enc", Org: "acme", Row: []string{"run-1", "2"}}
}

func seal(t *testing.T, k Key, p Place, plain string) Sealed {
	t.Helper()
	s, err := k.Seal(p, []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// stored is s as the database holds it.
func stored(t *testing.T, s Sealed) []byte {
	t.Helper()
	v, err := s.Value()
	if err != nil {
		t.Fatal(err)
	}
	b, ok := v.([]byte)
	if !ok {
		t.Fatalf("Value is a %T, want []byte", v)
	}
	return b
}

func scan(t *testing.T, b []byte) Sealed {
	t.Helper()
	var s Sealed
	if err := s.Scan(b); err != nil {
		t.Fatal(err)
	}
	return s
}

// cannotOpen checks that Open refuses s at p with ErrCannotOpen, returns
// no text, and names the place but not the value.
func cannotOpen(t *testing.T, what string, k Key, p Place, s Sealed, plain string) {
	t.Helper()
	got, err := k.Open(p, s)
	if !errors.Is(err, ErrCannotOpen) {
		t.Errorf("%s: error %v, want ErrCannotOpen", what, err)
		return
	}
	if got != nil {
		t.Errorf("%s: a refused value returned %d bytes", what, len(got))
	}
	if plain != "" && strings.Contains(err.Error(), plain) {
		t.Errorf("%s: the error holds the value", what)
	}
	if !strings.Contains(err.Error(), p.Table) || !strings.Contains(err.Error(), p.Column) {
		t.Errorf("%s: the error does not name the column: %v", what, err)
	}
}

func TestSealedRoundTrip(t *testing.T) {
	k := testKey(t)
	for _, plain := range []string{"", "x", "quote \" and nul \x00 and é", strings.Repeat("a", 300<<10)} {
		s := scan(t, stored(t, seal(t, k, testPlace(), plain)))
		if s.IsZero() {
			t.Fatalf("%d bytes: the sealed value is NULL", len(plain))
		}
		if id, ok := s.KeyID(); !ok || id != testID {
			t.Errorf("KeyID = %v, %v, want %v", id, ok, testID)
		}
		got, err := k.Open(testPlace(), s)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil {
			t.Error("an empty value came back as nil, which a database stores as NULL")
		}
		if string(got) != plain {
			t.Errorf("%d bytes came back as %d other bytes", len(plain), len(got))
		}
	}
	if bytes.Equal(stored(t, seal(t, k, testPlace(), "x")), stored(t, seal(t, k, testPlace(), "x"))) {
		t.Error("two seals of one value are equal: the nonce is not fresh")
	}
}

// TestSealedFormat pins the stored bytes: a value built here by hand, from
// the format's description alone, opens. Changing the format without a new
// version fails it.
// A value longer than 64 MiB is refused, by its length alone and naming its
// place: the sealed value's length can't overflow. One of 64 MiB is sealed.
func TestSealRefusesTooLarge(t *testing.T) {
	k := testKey(t)
	p := testPlace()
	big := make([]byte, MaxPlain+1)
	if _, err := k.Seal(p, big); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), p.Table) {
		t.Fatalf("a value of 64 MiB and a byte: %v, want a refusal that names the column", err)
	}
	if _, err := k.Seal(p, big[:MaxPlain]); err != nil {
		t.Fatalf("a value of 64 MiB: %v", err)
	}
}

func TestSealedFormat(t *testing.T) {
	p := testPlace()
	ad := []byte{1}
	for _, f := range []string{p.Table, p.Column, p.Org, p.Row[0], p.Row[1]} {
		ad = binary.BigEndian.AppendUint64(ad, uint64(len(f)))
		ad = append(ad, f...)
	}
	blk, err := aes.NewCipher(testSecret())
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("twelve bytes")
	b := slices.Concat([]byte{0x53, 0x47, 0x01}, testID[:], nonce)
	b = g.Seal(b, nonce, []byte("value"), ad)
	got, err := testKey(t).Open(p, scan(t, b))
	if err != nil || string(got) != "value" {
		t.Fatalf("a value in the documented format: %q, %v", got, err)
	}

	// And what Seal writes has that layout.
	b = stored(t, seal(t, testKey(t), p, "value"))
	if len(b) != 3+8+12+5+16 || !bytes.Equal(b[:11], slices.Concat([]byte{0x53, 0x47, 0x01}, testID[:])) {
		t.Fatalf("Seal wrote %d bytes with the header %x", len(b), b[:11])
	}
	if pt, err := g.Open(nil, b[11:23], b[23:], ad); err != nil || string(pt) != "value" {
		t.Fatalf("what Seal wrote is not in the documented format: %v", err)
	}
	// The schema's CHECK wants at least 39 bytes, which an empty value has.
	if n := len(stored(t, seal(t, testKey(t), p, ""))); n != 39 {
		t.Errorf("an empty value takes %d bytes, want 39", n)
	}
}

func TestSealedOpensOnlyInItsPlace(t *testing.T) {
	const plain = "made-up-value"
	k := testKey(t)
	s := seal(t, k, testPlace(), plain)
	for what, change := range map[string]func(*Place){
		"another table":           func(p *Place) { p.Table = "imports" },
		"another column":          func(p *Place) { p.Column = "error_enc" },
		"another organisation":    func(p *Place) { p.Org = "other" },
		"no organisation":         func(p *Place) { p.Org = "" },
		"another row":             func(p *Place) { p.Row = []string{"run-2", "2"} },
		"another second key":      func(p *Place) { p.Row = []string{"run-1", "3"} },
		"row keys swapped":        func(p *Place) { p.Row = []string{"2", "run-1"} },
		"a row key less":          func(p *Place) { p.Row = []string{"run-1"} },
		"a row key more":          func(p *Place) { p.Row = []string{"run-1", "2", ""} },
		"no row":                  func(p *Place) { p.Row = nil },
		"row keys joined":         func(p *Place) { p.Row = []string{"run-12"} },
		"row keys split anew":     func(p *Place) { p.Row = []string{"run-", "12"} },
		"table and column swap":   func(p *Place) { p.Table, p.Column = p.Column, p.Table },
		"table runs into column":  func(p *Place) { p.Table, p.Column = "runso", "utput_enc" },
		"column runs into org":    func(p *Place) { p.Column, p.Org = "output_enca", "cme" },
		"org runs into row":       func(p *Place) { p.Org, p.Row = "acmer", []string{"un-1", "2"} },
		"org moved into the row":  func(p *Place) { p.Org, p.Row = "", []string{"acme", "run-1", "2"} },
		"row moved into the org":  func(p *Place) { p.Org, p.Row = "run-1", []string{"acme", "2"} },
		"another case of the org": func(p *Place) { p.Org = "Acme" },
	} {
		p := testPlace()
		change(&p)
		cannotOpen(t, what, k, p, s, plain)
	}

	ab := Place{Table: "t", Column: "c", Row: []string{"a", "bc"}}
	cd := Place{Table: "t", Column: "c", Row: []string{"ab", "c"}}
	cannotOpen(t, `Row{"a","bc"} as Row{"ab","c"}`, k, cd, seal(t, k, ab, plain), plain)

	// Another key: another id, the same id over other bytes (a key of
	// another organisation or purpose put under this id), and the value
	// relabelled with the other key's id.
	other, _, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	cannotOpen(t, "another key", other, testPlace(), s, plain)
	otherSecret := testSecret()
	otherSecret[31] ^= 1
	same, err := NewKey(testID, otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	cannotOpen(t, "other key bytes under the same id", same, testPlace(), s, plain)
	b := bytes.Clone(stored(t, s))
	oid := other.ID()
	copy(b[3:11], oid[:])
	cannotOpen(t, "relabelled, with the other key", other, testPlace(), scan(t, b), plain)
	cannotOpen(t, "relabelled, with its own key", k, testPlace(), scan(t, b), plain)

	// It still opens where it belongs.
	if got, err := k.Open(testPlace(), s); err != nil || string(got) != plain {
		t.Errorf("in its own place: %v", err)
	}
}

func TestSealedRefusesChangedBytes(t *testing.T) {
	const plain = "made-up-value"
	k := testKey(t)
	a, b := stored(t, seal(t, k, testPlace(), plain)), stored(t, seal(t, k, testPlace(), "another-value"))
	refused := func(what string, c []byte) {
		t.Helper()
		var s Sealed
		if s.Scan(c) != nil {
			if !s.IsZero() {
				t.Errorf("%s: a refused Scan left a value", what)
			}
			return
		}
		cannotOpen(t, what, k, testPlace(), s, plain)
	}
	for i := range a {
		for bit := range 8 {
			c := bytes.Clone(a)
			c[i] ^= 1 << bit
			refused(fmt.Sprintf("byte %d, bit %d flipped", i, bit), c)
		}
		refused(fmt.Sprintf("cut to %d bytes", i), a[:i])
		refused(fmt.Sprintf("%d bytes cut from the start", i+1), a[i+1:])
	}
	refused("a byte added", append(bytes.Clone(a), 0))
	refused("two values joined", slices.Concat(a, b))
	refused("the nonce of another value", slices.Concat(a[:11], b[11:23], a[23:]))
	refused("the tag of another value", slices.Concat(a[:len(a)-16], b[len(b)-16:]))
}

func TestSealedRefusesPlain(t *testing.T) {
	good := stored(t, seal(t, testKey(t), testPlace(), "v"))
	other := bytes.Clone(good)
	other[2] = 2
	for what, src := range map[string]any{
		"text":                     "made-up-text",
		"empty text":               "",
		"a sealed value as text":   string(good),
		"a number":                 int64(7),
		"an empty blob":            []byte{},
		"a nil blob":               []byte(nil),
		"a plain blob":             []byte("made-up-text, longer than the shortest sealed value"),
		"the header alone":         good[:3],
		"a short blob":             good[:38],
		"another version's header": other,
	} {
		s := scan(t, good) // a reused destination must not keep its value
		err := s.Scan(src)
		if err == nil {
			t.Errorf("%s: Scan accepted it", what)
			continue
		}
		if strings.Contains(err.Error(), "made-up") {
			t.Errorf("%s: the error holds the text: %v", what, err)
		}
		if !s.IsZero() {
			t.Errorf("%s: the refused Scan kept a value", what)
		}
	}
}

// A value that names a later format version has its own error, which says
// that it may as well be damaged. Nothing of the value is repeated.
func TestNewerVersionIsItsOwnError(t *testing.T) {
	if got := ErrNewerVersion.Error(); got != "atrest: in a later format, or damaged" {
		t.Errorf("the error says %q", got)
	}
	k := testKey(t)
	good := stored(t, seal(t, k, testPlace(), "v"))
	for _, c := range []struct {
		version byte
		newer   bool
	}{{0, false}, {2, true}, {0x1f, true}, {' ', false}, {'x', false}} {
		b := bytes.Clone(good)
		b[2] = c.version
		var s Sealed
		err := s.Scan(b)
		if err == nil || !s.IsZero() {
			t.Errorf("version %d: error %v, zero %v", c.version, err, s.IsZero())
		}
		if errors.Is(err, ErrNewerVersion) != c.newer {
			t.Errorf("version %d: %v", c.version, err)
		}
		if c.newer && err.Error() != ErrNewerVersion.Error() {
			t.Errorf("version %d: the error says more than it should: %v", c.version, err)
		}
		enc := encryptFile(t, []byte("text"), testSecret(), testLabel)
		for _, at := range []int{3, 4 + 2} { // the file's version, its wrapped key's
			b := bytes.Clone(enc)
			b[at] = c.version
			err := DecryptFile(io.Discard, bytes.NewReader(b), testSecret(), testLabel)
			if errors.Is(err, ErrNewerVersion) != c.newer || errors.Is(err, ErrCannotOpen) == c.newer {
				t.Errorf("a file with version %d in byte %d: %v", c.version, at, err)
			}
		}
	}
	var s Sealed
	if err := s.Scan([]byte("SG\x02")); errors.Is(err, ErrNewerVersion) || err == nil {
		t.Errorf("three bytes: %v", err)
	}
}

// TestSchemaCheck runs the CHECK that cell.go gives for encrypted columns.
func TestSchemaCheck(t *testing.T) {
	src, err := os.ReadFile("cell.go")
	if err != nil {
		t.Fatal(err)
	}
	check := regexp.MustCompile(`(?m)^//\s+(CHECK \(.*\))$`).FindSubmatch(src)
	if check == nil {
		t.Fatal("cell.go gives no CHECK")
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE t (x BLOB " + string(check[1]) + ")"); err != nil {
		t.Fatal(err)
	}
	k := testKey(t)
	version := func(v byte) []byte {
		b := stored(t, seal(t, k, testPlace(), ""))
		b[2] = v
		return b
	}
	for _, c := range []struct {
		what string
		v    any
		ok   bool
	}{
		{"NULL", nil, true}, {"a value", seal(t, k, testPlace(), "v"), true}, {"an empty value", version(1), true},
		{"version 2", version(2), true}, {"version 31", version(0x1f), true},
		{"version 0", version(0), false}, {"version 32", version(0x20), false},
		{"a short blob", version(1)[:38], false}, {"an empty blob", []byte{}, false},
		{"text", "made-up text", false}, {"a value as text", string(version(1)), false}, {"a number", 7, false},
		{"a plain blob that starts with SG", []byte("SG made-up text, longer than the shortest value"), false},
	} {
		if _, err := db.Exec("INSERT INTO t VALUES (?)", c.v); (err == nil) != c.ok {
			t.Errorf("%s: %v, want accepted %v", c.what, err, c.ok)
		}
	}
}

func TestZeroSealedIsNull(t *testing.T) {
	var s Sealed
	if v, err := s.Value(); v != nil || err != nil {
		t.Errorf("Value = %v, %v, want NULL", v, err)
	}
	if _, ok := s.KeyID(); ok || !s.IsZero() {
		t.Error("the zero value has a key id, or is not zero")
	}
	// NULL is not an empty text: opening it is an error.
	cannotOpen(t, "NULL", testKey(t), testPlace(), s, "")
	s = seal(t, testKey(t), testPlace(), "v")
	if err := s.Scan(nil); err != nil || !s.IsZero() {
		t.Errorf("Scan(NULL) = %v, zero %v", err, s.IsZero())
	}
}

// A driver may reuse the buffer it hands to Scan, and a caller may change
// what Value returned.
func TestSealedOwnsItsBytes(t *testing.T) {
	k := testKey(t)
	b := bytes.Clone(stored(t, seal(t, k, testPlace(), "v")))
	s := scan(t, b)
	clear(b)
	clear(stored(t, s))
	if _, err := k.Open(testPlace(), s); err != nil {
		t.Error("the value changed with a buffer outside it")
	}
}

func TestKeys(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := NewKey(testID, make([]byte, n)); err == nil {
			t.Errorf("NewKey took %d bytes", n)
		}
		if _, err := MasterKey(make([]byte, n)); err == nil {
			t.Errorf("MasterKey took %d bytes", n)
		}
		if _, err := Derive(make([]byte, n), "p"); err == nil {
			t.Errorf("Derive took %d bytes", n)
		}
	}
	if _, err := Derive(testSecret(), ""); err == nil {
		t.Error("Derive took an empty purpose")
	}

	// NewKey keeps a copy.
	secret := testSecret()
	k, err := NewKey(testID, secret)
	if err != nil {
		t.Fatal(err)
	}
	s := seal(t, k, testPlace(), "v")
	clear(secret)
	if _, err := testKey(t).Open(testPlace(), s); err != nil {
		t.Error(err)
	}

	// RandomKey's bytes and id make the same key again.
	r, raw, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewKey(r.ID(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.Open(testPlace(), seal(t, r, testPlace(), "v")); err != nil {
		t.Error(err)
	}
	r2, raw2, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	if r.ID() == r2.ID() || bytes.Equal(raw, raw2) {
		t.Error("two random keys are alike")
	}

	// An id survives being stored as text.
	if testID.String() != "0102030405060708" {
		t.Errorf("KeyID prints %s", testID)
	}
	if id, err := ParseKeyID(testID.String()); err != nil || id != testID {
		t.Errorf("ParseKeyID = %v, %v", id, err)
	}
	for _, bad := range []string{"", "01", "0102030405060708ff", "010203040506070g", "010203040506070A"} {
		if _, err := ParseKeyID(bad); err == nil {
			t.Errorf("ParseKeyID took %q", bad)
		}
	}
}

// TestDerivedKeysPinned pins what is derived from a master key, against
// values computed with another HKDF: a change would lose every wrapped key.
func TestDerivedKeysPinned(t *testing.T) {
	m, err := MasterKey(testSecret())
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ID().String(); got != "2b36cc049f1e96bb" {
		t.Errorf("the master key's id is %s", got)
	}
	wrapping, err := hex.DecodeString("8660c94f3988866d3c856d05b73d01d23e4e83bdb8f10e3dbe1f5c1572f10c30")
	if err != nil {
		t.Fatal(err)
	}
	same, err := NewKey(m.ID(), wrapping)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := same.Open(testPlace(), seal(t, m, testPlace(), "v")); err != nil {
		t.Error("the wrapping key is not the pinned one")
	}
	d, err := Derive(testSecret(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(d); got != "fe56d1bb30eb407930216a9433d3be98bfcb3d0ba47a9ddcb5643cd3abd37cb3" {
		t.Error("the derived key is not the pinned one")
	}
	d2, err := Derive(testSecret(), "test2")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(d, d2) || bytes.Equal(d, wrapping) || bytes.Equal(d, testSecret()) {
		t.Error("two purposes share a key")
	}
	// The master key itself is never the key that encrypts.
	raw, err := NewKey(m.ID(), testSecret())
	if err != nil {
		t.Fatal(err)
	}
	cannotOpen(t, "the raw master key", raw, testPlace(), seal(t, m, testPlace(), "v"), "")
}

func TestZeroKeyIsRefused(t *testing.T) {
	var k Key
	if _, err := k.Seal(testPlace(), []byte("made-up")); err == nil {
		t.Error("the zero key sealed a value")
	}
	if _, err := k.Open(testPlace(), seal(t, testKey(t), testPlace(), "v")); err == nil {
		t.Error("the zero key opened a value")
	}
	for what, f := range map[string]func(){
		"Hash":              func() { k.Hash("request", "text") },
		"HashMatches":       func() { k.HashMatches("request", "text", "text") },
		"MatchesOldOrKeyed": func() { k.MatchesOldOrKeyed("request", "text", NewOldHash("text")) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s with the zero key did not panic: its hashes would be guessable", what)
				}
			}()
			f()
		}()
	}
}

// TestNothingPrintsAKeyOrAValue prints a key and a sealed value in every
// way, also inside other types, where fmt can't call their methods.
func TestNothingPrintsAKeyOrAValue(t *testing.T) {
	const plain = "made-up-value"
	secret := []byte("0123456789abcdef0123456789ABCDEF") // made up
	k, err := NewKey(testID, secret)
	if err != nil {
		t.Fatal(err)
	}
	s := seal(t, k, testPlace(), plain)
	type inner struct{ k Key }
	type outer struct {
		K Key
		k Key
		i inner
		p *Key
		l []Key
		m map[string]Key
	}
	type sealedIn struct {
		S Sealed
		s Sealed
	}
	o := outer{K: k, k: k, i: inner{k}, p: &k, l: []Key{k}, m: map[string]Key{"a": k}}
	var outs []string
	for _, v := range []any{k, &k, s, &s, o, &o, []Key{k}, sealedIn{s, s}} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%b", "%c", "%U", "%t"} {
			outs = append(outs, fmt.Sprintf(f, v))
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, string(b))
	}
	var leaks []string
	for _, b := range [][]byte{secret, []byte(plain)} {
		part := b[:8]
		leaks = append(leaks, string(part), fmt.Sprintf("%x", part), fmt.Sprintf("%X", part))
		for _, f := range []string{"%d", "%#v", "%o", "%b", "%c", "%U"} {
			// As a list prints inside a struct, without its brackets.
			leaks = append(leaks, strings.Trim(strings.TrimPrefix(fmt.Sprintf(f, part), "[]byte"), "[]{}"))
		}
	}
	for _, out := range outs {
		for _, l := range leaks {
			if strings.Contains(out, l) {
				t.Errorf("printed: %s", out)
			}
		}
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%d"} {
		if got := fmt.Sprintf(f, k); got != "[key]" {
			t.Errorf("%s of a key is %s", f, got)
		}
		if got := fmt.Sprintf(f, s); got != "[sealed]" {
			t.Errorf("%s of a sealed value is %s", f, got)
		}
	}
	if b, err := json.Marshal(k); err != nil || string(b) != `"[key]"` {
		t.Errorf("JSON of a key is %s, %v", b, err)
	}
}
