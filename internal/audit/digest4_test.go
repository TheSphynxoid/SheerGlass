package audit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

func TestHeadLine(t *testing.T) {
	h := Head{LogID: hexSum([]byte("id")), Org: "o1", Seq: 42, Hash: hexSum([]byte("hash"))}
	at := time.Date(2026, 12, 16, 9, 30, 0, 0, time.FixedZone("", 3600))
	line := h.Line(at)
	if want := "sheerglass-audit-head 1 " + h.LogID + " o1 42 " + h.Hash + " 2026-12-16T08:30:00Z"; line != want {
		t.Fatalf("Line = %q, want %q", line, want)
	}
	got, when, err := ParseHead(line)
	if err != nil || got != h || !when.Equal(at) {
		t.Errorf("ParseHead = %+v, %v, %v", got, when, err)
	}
	for _, bad := range []string{"", line + " ", " " + line, line + "\n", strings.Replace(line, " 1 ", " 2 ", 1), strings.Replace(line, " 42 ", " 042 ", 1),
		strings.Replace(line, " 42 ", " -1 ", 1), strings.Replace(line, " o1 ", "  ", 1), strings.ToUpper(line), strings.Replace(line, h.Hash, h.Hash[1:], 1),
		strings.Replace(line, "Z", "+00:00", 1), strings.Replace(line, " o1 ", " o1 o2 ", 1)} {
		if _, _, err := ParseHead(bad); err == nil {
			t.Errorf("ParseHead takes %q", bad)
		}
	}
}

// The links of a log's entries, as a witness gets them, lead from one head to
// the next, and to no other.
func TestContinues(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 5)
	ctx, sc := context.Background(), every(b.st, "o1")
	es, err := batch(ctx, sc, 0, 5)
	must(t, err)
	var links []Link
	for i, e := range b.entries(t, "o1") {
		salt, err := b.l.salt(ctx, "o1", es[i].seq)
		must(t, err)
		text, err := entryText(e.version, es[i].seq, "o1", e.actor, e.source, e.action, e.target, e.appID, e.data, time.Unix(0, e.at))
		must(t, err)
		links = append(links, Link{es[i].seq, contentHash(salt, text)})
	}
	at := Head{LogID: "id", Org: "o1", Seq: 2, Hash: b.hashOf(t, "o1", 2)}
	if got, err := Continues(at, links[2:]); err != nil || got != (Head{"id", "o1", 5, b.hashOf(t, "o1", 5)}) {
		t.Errorf("Continues = %+v, %v", got, err)
	}
	if got, err := Continues(at, nil); err != nil || got != at {
		t.Errorf("no links: %+v, %v", got, err)
	}
	for what, ls := range map[string][]Link{
		"a missing one":  links[3:],
		"a repeated one": links[1:],
		"a gap":          {links[2], links[4]},
		"two swapped":    {links[3], links[2]},
		"no hash":        {{3, "x"}},
	} {
		if _, err := Continues(at, ls); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v, want ErrConflict", what, err)
		}
	}
	other := slices.Clone(links[2:])
	other[0].Content = links[0].Content
	if got, err := Continues(at, other); err != nil || got.Hash == b.hashOf(t, "o1", 5) {
		t.Errorf("another content: %+v, %v", got, err)
	}
}

// A hash covers its place: no two inputs of two kinds, or of two splits, give
// one hash.
func TestHashesAreApart(t *testing.T) {
	if string(parts("t", "ab", "c")) == string(parts("t", "a", "bc")) || string(parts("t", "a")) == string(parts("t", "a", "")) {
		t.Error("two lists of parts give the same bytes")
	}
	tags := []string{tagEntry, tagLink, tagHead, tagLogID, tagLogs, tagPeriod, tagPeriodHash, tagPeriods, tagSnapshot}
	for i, a := range tags {
		for j, b := range tags {
			if i != j && strings.HasPrefix(a, b) {
				t.Errorf("%q begins with %q", a, b)
			}
		}
	}
}

// Whoever has the database, and knows everything of an entry but a short
// secret in it, can't tell the right guess from a wrong one: no value that is
// stored in the clear is one that they can compute from a guess.
func TestHashGivesNoGuess(t *testing.T) {
	ctx := context.Background()
	b := openBox(t, t.TempDir())
	at := time.Unix(1700000000, 0)
	data := func(pin string) string { return `{"pin":"` + pin + `"}` }
	const right = "4711"
	old, err := digest(DigestV3, GenesisHash, 1, "o1", "owner", SourceCLI, "spec.put", "galerie", "", data(right), at)
	must(t, err)
	must(t, storetest.Exec(ctx, b.st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"o1", 1, "owner", SourceCLI, DigestV3, "spec.put", "galerie", data(right), at.UnixNano(), GenesisHash, old))
	must(t, b.l.Start(ctx))
	_, err = b.l.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "spec.put", Target: "galerie", Data: map[string]any{"pin": right}, At: at})
	must(t, err)
	b.move(t)
	_, err = b.l.Append(ctx, Entry{OrgID: "o2", Actor: "owner", Action: "spec.put", Target: "galerie", Data: map[string]any{"pin": right}, At: at})
	must(t, err)
	b.move(t)

	// Everything that is in the database as it is, in hexadecimal and as text.
	q := store.Unscoped(b.st, "a thief reads it all")
	dump := func(q store.Querier) string {
		var out strings.Builder
		for _, table := range []string{"audit", "audit_heads", "audit_epochs"} {
			rows, err := q.QueryContext(ctx, `SELECT * FROM `+table)
			must(t, err)
			cols, err := rows.Columns()
			must(t, err)
			for rows.Next() {
				vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				must(t, rows.Scan(ptrs...))
				for _, v := range vals {
					if raw, ok := v.([]byte); ok {
						fmt.Fprintf(&out, "%x\n", raw)
					} else {
						fmt.Fprintln(&out, v)
					}
				}
			}
			must(t, rows.Err())
			rows.Close()
		}
		return out.String()
	}
	stored := dump(q)
	var hashes []string
	rows, err := q.QueryContext(ctx, `SELECT hash FROM audit WHERE hash<>'' UNION SELECT prev_hash FROM audit WHERE prev_hash<>''`)
	must(t, err)
	for rows.Next() {
		var h string
		must(t, rows.Scan(&h))
		hashes = append(hashes, h)
	}
	rows.Close()
	hashes = append(hashes, GenesisHash, "")

	// Every hash that can be computed from a guess without a key.
	from := func(pin string) (out []string) {
		for _, org := range []string{"o1", "o2"} {
			for seq := int64(1); seq <= 4; seq++ {
				for v := DigestV1; v <= DigestV4; v++ {
					text, err := entryText(v, seq, org, "owner", SourceCLI, "spec.put", "galerie", "", data(pin), at)
					must(t, err)
					content := contentHash("", text)
					out = append(out, content, hexSum(text))
					for _, prev := range hashes {
						for _, h := range []string{hexSum(append([]byte(prev), text...)), linkHash(prev, content)} {
							out = append(out, h)
							for _, o := range []string{"o1", "o2"} {
								out = append(out, hex.EncodeToString(logsHash([]Head{{Org: o, Seq: seq, Hash: h}})))
							}
						}
					}
				}
			}
		}
		return out
	}
	seen := func(stored, pin string) bool {
		return slices.ContainsFunc(from(pin), func(h string) bool { return strings.Contains(stored, h) })
	}
	for _, pin := range []string{right, "0000"} {
		if seen(stored, pin) {
			t.Errorf("the guess %s can be told from the others", pin)
		}
	}
	// The same search finds the old hash where v0.18.0 had it.
	if plain := dump(storetest.Read(t, b.st)); !seen(plain, right) || seen(plain, "0000") {
		t.Error("the search doesn't find the hash of v0.18.0 either, so it proves nothing")
	}
}

// The logs of the older releases verify after the upgrade, and an older digest
// after a new one is a fault.
func TestOldDigestsStillVerify(t *testing.T) {
	ctx := context.Background()
	master := make([]byte, 32) // the fixtures': bytes 1 to 32
	for i := range master {
		master[i] = byte(i + 1)
	}
	for _, release := range []string{"v0_17_4", "v0_18_0"} {
		raw, err := os.ReadFile(filepath.Join("..", "api", "testdata", release, "sheerglass.db"))
		must(t, err)
		dir := t.TempDir()
		must(t, os.WriteFile(filepath.Join(dir, "state.db"), raw, 0o600))
		st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: master})
		must(t, err)
		defer st.Close()
		b := box{dir, st, New(st, WithSigner(FileSigner(dir, master)))}
		must(t, b.l.Start(ctx))
		b.add(t, "default", 2)
		b.move(t)
		b.add(t, "default", 1)
		b.intact(t, release, "default")
		if r := b.verify(t, "default"); r.OldTo < 4 || r.SignedTo != r.OldTo+4 {
			t.Errorf("%s: %+v", release, r)
		}
	}
	b := openBox(t, t.TempDir())
	h := insertV1(t, b.st, GenesisHash, 1, "owner", "x")
	h = insertV2(t, b.st, h, 2, "x")
	insertV3(t, b.st, h, 3, "x")
	must(t, b.l.Start(ctx))
	b.intact(t, "v1 to v3", "default")
	insertV3(t, b.st, b.hashOf(t, "default", 4), 5, "x")
	if r := b.verify(t, "default"); r.FirstBad != 5 {
		t.Errorf("v3 after v4: %+v", r)
	}
}
