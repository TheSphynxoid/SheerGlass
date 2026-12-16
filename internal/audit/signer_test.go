package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// box is a state folder with its database, its signing key and the log.
type box struct {
	dir string
	st  *store.Store
	l   *Log
}

// openBox opens the box in dir as a process that starts does.
func openBox(t testing.TB, dir string) box {
	t.Helper()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return box{dir, st, New(st, WithSigner(FileSigner(dir, storetest.Master)))}
}

// newBox is a new box whose server has started.
func newBox(t testing.TB) box {
	t.Helper()
	b := openBox(t, t.TempDir())
	if err := b.l.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return b
}

// reopened is the same box in another process.
func (b box) reopened(t testing.TB) box { return openBox(t, b.dir) }

// forgetful is the same box with nothing in memory, as after a start.
func (b box) forgetful() box {
	return box{b.dir, b.st, New(b.st, WithSigner(FileSigner(b.dir, storetest.Master)))}
}

// copied is what somebody who took the whole state folder has.
func (b box) copied(t testing.TB) box {
	t.Helper()
	dir := t.TempDir()
	if err := b.st.Backup(context.Background(), filepath.Join(dir, "state.db")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{KeyFile, NextKeyFile, HeadsFile, NextHeadsFile} {
		raw, err := os.ReadFile(filepath.Join(b.dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return openBox(t, dir)
}

func (b box) exec(t testing.TB, q string, args ...any) {
	t.Helper()
	if _, err := store.Unscoped(b.st, "an attack").ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (b box) int(t testing.TB, q string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := store.Unscoped(b.st, "look").QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func (b box) add(t testing.TB, org string, n int) {
	t.Helper()
	for range n {
		if _, err := b.l.Append(context.Background(), Entry{OrgID: org, Actor: "owner", Action: "spec.put", Target: "galerie", Data: map[string]any{"n": n}}); err != nil {
			t.Fatal(err)
		}
	}
}

func (b box) move(t testing.TB) {
	t.Helper()
	if err := b.l.MoveKey(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// accept accepts what is wrong now.
func (b box) accept(t testing.TB, by, reason string) error {
	t.Helper()
	return b.acceptFor(context.Background(), by, reason, false)
}

func (b box) acceptFor(ctx context.Context, by, reason string, leaveOut bool) error {
	seen, err := b.l.CheckAll(ctx, 0)
	if err != nil {
		return err
	}
	_, err = b.l.Accept(ctx, Acceptance{By: by, Reason: reason, Seen: seen.Fingerprint(), LeaveOutLocked: leaveOut})
	return err
}

func (b box) verify(t testing.TB, org string) Result {
	t.Helper()
	r, err := b.l.Verify(context.Background(), every(b.st, org))
	if err != nil {
		t.Fatal(err)
	}
	if (r.FirstBad == 0) != (r.Reason == "") {
		t.Errorf("Verify = %+v: a reason without an entry, or the other way round", r)
	}
	return r
}

func (b box) checkAll(t testing.TB) BoxResult {
	t.Helper()
	r, err := b.l.CheckAll(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// intact fails unless the logs of orgs, and the box, check out.
func (b box) intact(t testing.TB, what string, orgs ...string) {
	t.Helper()
	for _, org := range orgs {
		if r := b.verify(t, org); r.FirstBad != 0 {
			t.Errorf("%s: %s's log: %+v", what, org, r)
		}
	}
	if r := b.checkAll(t); len(r.Problems) != 0 {
		t.Errorf("%s: %+v", what, r.Problems)
	}
}

// broken fails unless org's log is reported, by Verify and by CheckAll, also by
// a process that has nothing in its memory.
func (b box) broken(t testing.TB, what, org string, reasons ...string) {
	t.Helper()
	for _, b := range []box{b, b.forgetful()} {
		r, all := b.verify(t, org), b.checkAll(t)
		if r.FirstBad == 0 || !slices.Contains(reasons, r.Reason) {
			t.Errorf("%s: Verify = %+v; want one of %q", what, r, reasons)
		}
		if !slices.ContainsFunc(all.Problems, func(p Problem) bool {
			return (p.Org == org || p.Org == "") && slices.Contains(reasons, p.Reason)
		}) {
			t.Errorf("%s: CheckAll = %+v; want one of %q", what, all.Problems, reasons)
		}
	}
}

// plain is an entry as somebody with every key of the database reads it.
type plain struct {
	version                                    int
	actor, source, action, target, appID, data string
	at                                         int64
}

func (b box) entries(t testing.TB, org string) []plain {
	t.Helper()
	ctx, sc := context.Background(), every(b.st, org)
	es, err := batch(ctx, sc, 0, 1<<40)
	if err != nil {
		t.Fatal(err)
	}
	var out []plain
	for _, e := range es {
		data, err := openCell(ctx, sc, "data_enc", e.seq, e.data)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, plain{int(e.version), e.actor, e.source, e.action, e.target, e.appID, string(data), e.at})
	}
	return out
}

// forge replaces org's whole log by es and computes every hash, as somebody
// with all keys but the signing key can. It returns the newest hash.
func (b box) forge(t testing.TB, org string, es []plain) string {
	t.Helper()
	ctx, prev, old := context.Background(), GenesisHash, false
	if err := b.st.Tx(ctx, func(tx *store.Store) error {
		q, sc := store.Unscoped(tx, "an attack"), every(b.st, org).In(tx)
		if _, err := q.ExecContext(ctx, `DELETE FROM audit WHERE org_id=?`, org); err != nil {
			return err
		}
		for i, e := range es {
			seq := int64(i + 1)
			text, err := entryText(e.version, seq, org, e.actor, e.source, e.action, e.target, e.appID, e.data, time.Unix(0, e.at))
			if err != nil {
				return err
			}
			hash := hexSum(append([]byte(prev), text...))
			if e.version == DigestV4 {
				salt, err := b.l.salt(ctx, org, seq)
				if err != nil {
					return err
				}
				hash = linkHash(prev, contentHash(salt, text))
			}
			key, err := store.RowKey(seq)
			if err != nil {
				return err
			}
			data, err := sc.Seal(ctx, "audit", "data_enc", key, []byte(e.data))
			if err != nil {
				return err
			}
			row := storedHashes{prev: prev, hash: hash}
			var sealed any
			if e.version < DigestV4 || old {
				if sealed, err = sc.Seal(ctx, "audit", "old_hashes_enc", key, store.JoinHashes(hash, prev)); err != nil {
					return err
				}
				row.prev = ""
				if e.version < DigestV4 {
					row.hash = ""
				}
			}
			if _, err := q.ExecContext(ctx, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, app_id, data_enc, at, prev_hash, hash, old_hashes_enc)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, org, seq, e.actor, e.source, e.version, e.action, e.target, e.appID, data, e.at, row.prev, row.hash, sealed); err != nil {
				return err
			}
			prev, old = hash, e.version < DigestV4
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return prev
}

// oldCheck is v0.18.0's check: every entry's hash and the one before it, and no
// signature. It knows the new digest too.
func (b box) oldCheck(t testing.TB, org string) int64 {
	t.Helper()
	r, err := New(b.st).newCheck(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	r = &check{l: New(b.st), state: store.AuditState{Logs: r.state.Logs}, full: true, own: map[string]*problems{}}
	if _, err := r.walk(context.Background(), every(b.st, org)); err != nil {
		t.Fatal(err)
	}
	p, _ := r.of(org).first()
	return p.From
}

func changed(es []plain, i int) []plain {
	es = slices.Clone(es)
	es[i].actor = "mallory"
	return es
}

func TestNewBoxIsSigned(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 3)
	b.add(t, "o2", 1)
	b.intact(t, "new logs", "o1", "o2")
	if r := b.verify(t, "o1"); r.SignedTo != 3 || r.OldTo != 0 {
		t.Errorf("Verify = %+v, want signed to 3", r)
	}
	if r := b.checkAll(t); !isHash(r.LogID) || len(r.Breaks) != 0 {
		t.Errorf("CheckAll = %+v", r)
	}
	fi, err := os.Stat(filepath.Join(b.dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("%s has the mode %v", KeyFile, fi.Mode())
	}
	// An organisation without a log is intact too.
	if r := b.verify(t, "o3"); r.FirstBad != 0 || r.SignedTo != 0 {
		t.Errorf("an empty log: %+v", r)
	}
}

// What everybody who could write the database could do to v0.18.0's log: change
// an entry and compute every later hash again.
func TestRewrittenChainIsSeen(t *testing.T) {
	b := openBox(t, t.TempDir())
	h := insertV1(t, b.st, GenesisHash, 1, "owner", "galerie")
	h = insertV2(t, b.st, h, 2, "galerie")
	insertV3(t, b.st, h, 3, "galerie")
	if err := b.l.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.add(t, "default", 3)
	b.intact(t, "before", "default")
	es := b.entries(t, "default")
	if len(es) != 7 || es[3].action != SealAction {
		t.Fatalf("%d entries, the fourth %q", len(es), es[3].action)
	}
	for _, i := range []int{0, 2, 3, 4, 6} { // old ones, the seal, new ones
		c := b.copied(t)
		c.forge(t, "default", changed(es, i))
		if bad := c.oldCheck(t, "default"); bad != 0 {
			t.Fatalf("entry %d: the forged log has wrong hashes at %d", i+1, bad)
		}
		what := fmt.Sprintf("entry %d rewritten", i+1)
		c.broken(t, what, "default", ReasonHead, ReasonLogs, ReasonChanged)
		if r := c.verify(t, "default"); r.FirstBad > int64(i+1) {
			t.Errorf("%s: the first bad entry is %d", what, r.FirstBad)
		}
		// The head made to fit, but not signed.
		c.exec(t, `UPDATE audit_heads SET hash=(SELECT hash FROM audit WHERE org_id='default' ORDER BY seq DESC LIMIT 1)`)
		c.broken(t, what+" with its head", "default", ReasonSignature, ReasonLogs, ReasonChanged)
	}
	// One entry alone, with the right hash of its own: the signed head still fits,
	// and only the next entry shows that another one was there.
	for _, i := range []int{1, 4} {
		c, forged := b.copied(t), b.copied(t)
		forged.forge(t, "default", changed(es, i))
		row := make([]any, 5)
		must(t, store.Unscoped(forged.st, "look").QueryRowContext(context.Background(),
			`SELECT actor, data_enc, prev_hash, hash, old_hashes_enc FROM audit WHERE org_id='default' AND seq=?`, i+1).Scan(&row[0], &row[1], &row[2], &row[3], &row[4]))
		c.exec(t, `UPDATE audit SET actor=?, data_enc=?, prev_hash=?, hash=?, old_hashes_enc=? WHERE org_id='default' AND seq=?`, append(row, i+1)...)
		if r := c.verify(t, "default"); r.FirstBad != int64(i+2) || r.Reason != ReasonLink || r.SignedTo != 7 {
			t.Errorf("entry %d replaced alone: %+v", i+1, r)
		}
	}
	// An entry changed without its hash is named itself.
	for i := range es {
		b.exec(t, `UPDATE audit SET actor='mallory' WHERE org_id='default' AND seq=?`, i+1)
		if r := b.verify(t, "default"); r.FirstBad != int64(i+1) || r.Reason != ReasonAltered {
			t.Errorf("entry %d changed: %+v", i+1, r)
		}
		b.exec(t, `UPDATE audit SET actor=? WHERE org_id='default' AND seq=?`, es[i].actor, i+1)
	}
	b.intact(t, "put back", "default")
}

// insertV3 writes an entry as v0.18.0 did.
func insertV3(t testing.TB, st *store.Store, prev string, seq int64, target string) string {
	t.Helper()
	at := time.Unix(1700000000+seq, 0)
	h, err := digest(DigestV3, prev, seq, "default", "owner", SourceCLI, "spec.put", target, "", `{}`, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(context.Background(), st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"default", seq, "owner", SourceCLI, DigestV3, "spec.put", target, `{}`, at.UnixNano(), prev, h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAddedEntryIsSeen(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 4)
	es := b.entries(t, "o1")
	for at := 0; at <= len(es); at++ {
		c := b.copied(t)
		c.forge(t, "o1", slices.Insert(slices.Clone(es), at, es[0]))
		if bad := c.oldCheck(t, "o1"); bad != 0 {
			t.Fatalf("wrong hashes at %d", bad)
		}
		c.broken(t, fmt.Sprintf("an entry added as number %d", at+1), "o1", ReasonHead, ReasonUnsigned)
	}
	// And one removed.
	for at := range es {
		c := b.copied(t)
		c.forge(t, "o1", slices.Delete(slices.Clone(es), at, at+1))
		c.broken(t, fmt.Sprintf("entry %d removed", at+1), "o1", ReasonMissing)
	}
}

func TestReplacedOrgLogIsSeen(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 3)
	b.add(t, "o2", 3)
	c := b.copied(t)
	c.forge(t, "o1", changed(c.entries(t, "o2"), 1))
	c.broken(t, "o2's log over o1's", "o1", ReasonHead)
	// With o2's signed head.
	c.exec(t, `UPDATE audit_heads SET (seq, hash, signature)=(SELECT seq, hash, signature FROM audit_heads WHERE org_id='o2') WHERE org_id='o1'`)
	c.broken(t, "and its head", "o1", ReasonSignature)
	if r := c.verify(t, "o2"); r.FirstBad != 0 {
		t.Errorf("o2's own log: %+v", r)
	}
	// A log deleted whole, heads too, once the key moved over it.
	b.move(t)
	c = b.copied(t)
	c.exec(t, `DELETE FROM audit WHERE org_id='o1'`)
	c.broken(t, "o1's log deleted", "o1", ReasonMissing)
	c.exec(t, `DELETE FROM audit_heads WHERE org_id='o1'`)
	c.broken(t, "with its heads", "o1", ReasonLogs)
}

func TestEveryHeadFieldIsSigned(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 2)
	b.move(t)
	b.add(t, "o1", 2)
	b.add(t, "o2", 2)
	b.intact(t, "before", "o1", "o2")
	for what, set := range map[string]string{
		"sequence number": `seq=1`,
		"hash":            `hash=(SELECT hash FROM audit WHERE org_id='o2' AND seq=1)`,
		"signature":       `signature=(SELECT signature FROM audit_heads WHERE org_id='o1' AND epoch=1)`,
		"organisation":    `org_id='o3'`,
		"period":          `epoch=1`,
		"a later period":  `epoch=3`,
	} {
		c := b.copied(t)
		c.exec(t, `UPDATE audit_heads SET `+set+` WHERE org_id='o2'`)
		c.broken(t, what, "o2", ReasonSignature, ReasonUnsigned, ReasonLogs)
		if r := c.checkAll(t); !slices.ContainsFunc(r.Problems, func(p Problem) bool { return p.Reason == ReasonSignature || p.Reason == ReasonLogs }) {
			t.Errorf("%s: no signature is reported: %+v", what, r.Problems)
		}
	}
	// The log id is in no column: a signature under another one.
	c := b.copied(t)
	k, err := c.key()
	if err != nil {
		t.Fatal(err)
	}
	hash := c.hashOf(t, "o2", 2)
	sig := ed25519.Sign(k.priv, headText(2, Head{LogID: hexSum(nil), Org: "o2", Seq: 2, Hash: hash}))
	c.exec(t, `UPDATE audit_heads SET signature=? WHERE org_id='o2'`, sig)
	c.broken(t, "log id", "o2", ReasonSignature)
	// The same with the right one is right, so it was the log id.
	sig = ed25519.Sign(k.priv, headText(2, Head{LogID: k.run.LogID, Org: "o2", Seq: 2, Hash: hash}))
	c.exec(t, `UPDATE audit_heads SET signature=? WHERE org_id='o2'`, sig)
	c.intact(t, "signed again", "o2")
}

// key is the box's own signing key.
func (b box) key() (*heldKey, error) {
	return FileSigner(b.dir, storetest.Master).(*fileSigner).read(KeyFile)
}

func (b box) hashOf(t testing.TB, org string, seq int64) string {
	t.Helper()
	var h string
	if err := store.Unscoped(b.st, "look").QueryRowContext(context.Background(), `SELECT hash FROM audit WHERE org_id=? AND seq=?`, org, seq).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

// brokenSigner fails as the database does, not for want of a key.
type brokenSigner struct {
	Signer
	err error
}

func (s brokenSigner) SignHead(ctx context.Context, w *store.Scoped, next Head) ([]byte, int64, error) {
	if s.err != nil {
		return nil, 0, s.err
	}
	return s.Signer.SignHead(ctx, w, next)
}

func TestAppendAndHeadAreOneWrite(t *testing.T) {
	ctx := context.Background()
	t.Run("an error", func(t *testing.T) {
		b := newBox(t)
		b.add(t, "o1", 2)
		boom := errors.New("the disk is gone")
		l := New(b.st, WithSigner(brokenSigner{FileSigner(b.dir, storetest.Master), boom}))
		if err := b.st.Tx(ctx, func(tx *store.Store) error {
			_, err := l.In(tx).Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "a"})
			return err
		}); !errors.Is(err, boom) {
			t.Fatalf("Append = %v", err)
		}
		if n, h := b.int(t, `SELECT COUNT(*) FROM audit WHERE org_id='o1'`), b.int(t, `SELECT seq FROM audit_heads WHERE org_id='o1'`); n != 2 || h != 2 {
			t.Errorf("%d entries, the head at %d; want 2 and 2", n, h)
		}
		b.intact(t, "after it", "o1")
	})
	t.Run("a kill", func(t *testing.T) {
		b := newBox(t)
		b.add(t, "o1", 2)
		b.st.Close()
		out, err := helper(t, "kill-append", b.dir).CombinedOutput()
		if !strings.Contains(string(out), "killed between") {
			t.Fatalf("the process: %v\n%s", err, out)
		}
		b = b.reopened(t)
		if n, h := b.int(t, `SELECT COUNT(*) FROM audit WHERE org_id='o1'`), b.int(t, `SELECT seq FROM audit_heads WHERE org_id='o1'`); n != 2 || h != 2 {
			t.Errorf("%d entries, the head at %d; want 2 and 2", n, h)
		}
		b.add(t, "o1", 1)
		b.intact(t, "after it", "o1")
	})
	t.Run("several at once", func(t *testing.T) {
		b := newBox(t)
		other := helper(t, "append", b.dir)
		out, err := other.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		other.Stderr = os.Stderr
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewReader(out)
		if _, err := lines.ReadString('\n'); err != nil { // it has begun
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Go(func() {
				for i := range 12 {
					if _, err := b.l.Append(ctx, Entry{OrgID: fmt.Sprint("o", (g+i)%3), Actor: "owner", Action: "a"}); err != nil {
						t.Error(err)
					}
				}
			})
		}
		// The key moves meanwhile, as it does in a server.
		for range 4 {
			if err := b.l.MoveKey(ctx); err != nil {
				t.Error(err)
			}
		}
		wg.Wait()
		if rest, err := io.ReadAll(lines); err != nil || !strings.Contains(string(rest), "done") {
			t.Errorf("the other process: %q, %v", rest, err)
		}
		if err := other.Wait(); err != nil {
			t.Fatal(err)
		}
		if n := b.int(t, `SELECT COUNT(*) FROM audit WHERE org_id<>'_platform'`); n != 8*12+24 {
			t.Errorf("%d entries, want %d", n, 8*12+24)
		}
		b.intact(t, "after them", "o0", "o1", "o2")
	})
}

// helper runs this test binary again as another process on the box in dir.
func helper(t testing.TB, what, dir string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "-test.v")
	cmd.Env = append(os.Environ(), "AUDIT_HELPER="+what, "AUDIT_DIR="+dir)
	return cmd
}

func TestHelperProcess(t *testing.T) {
	what, dir := os.Getenv("AUDIT_HELPER"), os.Getenv("AUDIT_DIR")
	if what == "" {
		t.Skip("run by other tests")
	}
	ctx := context.Background()
	b := openBox(t, dir)
	stop := func(at string) {
		fmt.Println("killed between", at)
		os.Exit(3)
	}
	switch {
	case what == "append":
		fmt.Println("begun")
		for i := range 24 {
			if _, err := b.l.Append(ctx, Entry{OrgID: fmt.Sprint("o", i%3), Actor: "owner", Action: "b"}); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Println("done")
	case what == "kill-append":
		_ = b.st.Tx(ctx, func(tx *store.Store) error {
			l := b.l.In(tx)
			e := Entry{OrgID: "o1", Actor: "owner", Action: "a", DigestVersion: DigestV4, At: time.Now()}
			if _, _, err := l.insert(ctx, l.whole("o1"), l.whole("o1"), &e, `{}`); err != nil {
				t.Fatal(err)
			}
			stop("the entry and its head")
			return nil
		})
	case strings.HasPrefix(what, "kill "):
		// "kill <operation> <step>"
		op, step, _ := strings.Cut(strings.TrimPrefix(what, "kill "), " ")
		afterStep = func(s string) error {
			if s == step {
				stop(s)
			}
			return nil
		}
		if err := operation(b, op); err != nil {
			t.Fatal(err)
		}
	}
}

// operation is a change of the signing key.
func operation(b box, op string) error {
	ctx := context.Background()
	switch op {
	case "start":
		return b.l.Start(ctx)
	case "move":
		return b.l.MoveKey(ctx)
	case "accept":
		return b.acceptFor(ctx, "vera", "the key was lost", false)
	}
	return errors.New("no such operation")
}

// logged is what fn writes to the server's log.
func logged(t testing.TB, fn func()) string {
	t.Helper()
	var b bytes.Buffer
	was := log.Writer()
	log.SetOutput(&b)
	defer log.SetOutput(was)
	fn()
	return b.String()
}

func TestAppendNeverSignsOverAMismatch(t *testing.T) {
	for _, c := range []struct {
		name   string
		attack func(t *testing.T, b box)
		reason string
	}{
		{"the newest entry forged", func(t *testing.T, b box) {
			es := b.entries(t, "o1")
			b.forge(t, "o1", changed(es, len(es)-1))
		}, ReasonHead},
		{"its head made to fit", func(t *testing.T, b box) {
			es := b.entries(t, "o1")
			h := b.forge(t, "o1", changed(es, len(es)-1))
			b.exec(t, `UPDATE audit_heads SET hash=?`, h)
		}, ReasonSignature},
		{"the newest entry cut off", func(t *testing.T, b box) { b.exec(t, `DELETE FROM audit WHERE seq=3`) }, ReasonHead},
		{"an entry added", func(t *testing.T, b box) {
			es := b.entries(t, "o1")
			b.forge(t, "o1", append(es, es[0]))
		}, ReasonUnsigned},
		{"the head deleted", func(t *testing.T, b box) { b.exec(t, `DELETE FROM audit_heads`) }, ReasonUnsigned},
		{"the head damaged", func(t *testing.T, b box) { b.exec(t, `UPDATE audit_heads SET epoch='x', seq='y'`) }, ReasonSignature},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBox(t)
			b.add(t, "o1", 3)
			c.attack(t, b)
			var was string
			look := func() (out string) {
				if err := store.Unscoped(b.st, "look").QueryRowContext(context.Background(),
					`SELECT COALESCE(group_concat(org_id||epoch||seq||hash||hex(signature)), '') FROM audit_heads`).Scan(&out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			was = look()
			n := b.int(t, `SELECT COUNT(*) FROM audit`)
			said := logged(t, func() { b.add(t, "o1", 3) })
			if look() != was {
				t.Error("the signed head was replaced")
			}
			if got := b.int(t, `SELECT COUNT(*) FROM audit`); got != n+3 {
				t.Errorf("%d entries, want %d", got, n+3)
			}
			if strings.Count(said, "\n") != 1 || !strings.Contains(said, "organisation o1: the entries from") {
				t.Errorf("logged %q, want one line", said)
			}
			b.broken(t, c.name, "o1", c.reason, ReasonUnsigned)
			// Another log goes on being signed.
			b.add(t, "o2", 1)
			if r := b.verify(t, "o2"); r.SignedTo != 1 {
				t.Errorf("another log: %+v", r)
			}
		})
	}
}

// A change of the content alone leaves the hash and the signature of the entry
// right, so they still show the change, and later entries stay signed.
func TestAlteredNewestEntryStaysSeen(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 3)
	b.exec(t, `UPDATE audit SET actor='mallory' WHERE seq=3`)
	b.add(t, "o1", 2)
	if r := b.verify(t, "o1"); r.FirstBad != 3 || r.Reason != ReasonAltered || r.SignedTo != 5 {
		t.Errorf("Verify = %+v, want entry 3 altered and all signed", r)
	}
}

func TestAppendWithoutAKey(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, path string){
		"missing":  func(t *testing.T, path string) { must(t, os.Remove(path)) },
		"empty":    func(t *testing.T, path string) { must(t, os.WriteFile(path, nil, 0o600)) },
		"a folder": func(t *testing.T, path string) { must(t, os.Remove(path)); must(t, os.Mkdir(path, 0o700)) },
		"one byte changed": func(t *testing.T, path string) {
			raw, err := os.ReadFile(path)
			must(t, err)
			raw[len(raw)-1] ^= 1
			must(t, os.WriteFile(path, raw, 0o600))
		},
		"another master key": func(t *testing.T, path string) {
			s := FileSigner(filepath.Dir(path), storetest.Master).(*fileSigner)
			k, err := s.read(KeyFile)
			must(t, err)
			s.master = func() []byte { return bytes.Repeat([]byte{8}, 32) }
			raw, err := s.encode(k)
			must(t, err)
			must(t, os.WriteFile(path, raw, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			b.add(t, "o1", 2)
			spoil(t, filepath.Join(b.dir, KeyFile))
			b = b.reopened(t)
			// Nothing is written yet, and the check says it all the same.
			if r := b.verify(t, "o1"); r.Reason != ReasonNoKey || r.SignedTo != 2 || r.FirstBad != 3 {
				t.Errorf("before: %+v", r)
			}
			said := logged(t, func() {
				if err := b.l.Start(context.Background()); !errors.Is(err, ErrNoKey) {
					t.Errorf("Start = %v, want ErrNoKey", err)
				}
				b.add(t, "o1", 2)
				b.add(t, "o2", 1)
			})
			if !strings.Contains(said, "have no signature") || !strings.Contains(said, b.dir) {
				t.Errorf("logged %q", said)
			}
			b.broken(t, "after", "o1", ReasonUnsigned, ReasonNoKey)
			if n := b.int(t, `SELECT COUNT(*) FROM audit WHERE org_id<>'_platform'`); n != 5 {
				t.Errorf("%d entries, want 5", n)
			}
			// No key is made in its place.
			if n := b.int(t, `SELECT COUNT(*) FROM audit_epochs`); n != 1 {
				t.Errorf("%d periods, want 1", n)
			}
		})
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Only a database that was never signed, on a box without a key, gets a first
// one.
func TestFirstKeyOnlyOnce(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 2)
	old := b.checkAll(t).LogID
	for what, spoil := range map[string]func(c box){
		"the signatures deleted": func(c box) { c.exec(t, `DELETE FROM audit_epochs`); c.exec(t, `DELETE FROM audit_heads`) },
		"a database from before them": func(c box) {
			c.exec(t, `DELETE FROM audit_epochs`)
			c.exec(t, `DELETE FROM audit_heads`)
			c.exec(t, `DELETE FROM audit`)
			insertV3(t, c.st, GenesisHash, 1, "x")
		},
	} {
		c := b.copied(t)
		spoil(c)
		c = c.forgetful()
		if err := c.l.Start(context.Background()); !errors.Is(err, ErrNoKey) {
			t.Errorf("%s: Start = %v, want ErrNoKey", what, err)
		}
		if r := c.checkAll(t); r.LogID != "" || len(r.Problems) == 0 || r.Problems[0].Reason != ReasonNeverSigned {
			t.Errorf("%s: %+v", what, r)
		}
		c.add(t, "o1", 1) // and work goes on
		if r := c.verify(t, "o1"); r.FirstBad != 1 {
			t.Errorf("%s: %+v", what, r)
		}
	}
	if id := b.reopened(t).checkAll(t).LogID; id != old {
		t.Errorf("the log id changed from %s to %s", old, id)
	}
}

// The first key seals what is there, and says so: how many entries, and a break
// that was there already.
func TestFirstSealSaysHowTheLogWas(t *testing.T) {
	b := openBox(t, t.TempDir())
	h := GenesisHash
	for i := range 5 {
		h = insertV3(t, b.st, h, int64(i+1), "galerie")
	}
	b.exec(t, `UPDATE audit SET actor='mallory' WHERE seq=3`)
	if err := b.l.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	es, err := b.l.List(context.Background(), every(b.st, "default"), Filter{Action: SealAction})
	if err != nil || len(es) != 1 {
		t.Fatalf("%d sealing entries, %v", len(es), err)
	}
	if d := es[0].Data; d["entries"] != 5.0 || d["first_bad"] != 3.0 || d["period"] != 1.0 || es[0].Source != SourceSystem {
		t.Errorf("the seal is %+v", es[0])
	}
	// A sealed log that is taken out whole, before the key moves.
	c := b.copied(t)
	c.exec(t, `DELETE FROM audit`)
	c.exec(t, `DELETE FROM audit_heads`)
	if r := c.checkAll(t); len(r.Problems) != 3 || r.Problems[0].Reason != ReasonLogs || r.Problems[2].Reason != ReasonGone {
		t.Errorf("a sealed log deleted: %+v", r.Problems)
	}
	b.add(t, "default", 2)
	b.move(t)
	// The break stays reported, at its place.
	if r := b.verify(t, "default"); r.FirstBad != 3 || r.Reason != ReasonAltered || r.OldTo != 5 || r.SignedTo != 8 {
		t.Errorf("Verify = %+v", r)
	}
	if r := b.checkAll(t); len(r.Problems) != 1 {
		t.Errorf("CheckAll = %+v, want the one break", r.Problems)
	}
	// What else changes in the old entries is seen too, though the chain is
	// broken there anyway.
	c = b.copied(t)
	c.exec(t, `UPDATE audit SET actor='vera' WHERE seq=3`)
	if r := c.verify(t, "default"); r.FirstBad != 1 || r.Reason != ReasonChanged {
		t.Errorf("the broken entry changed again: %+v", r)
	}
}

// What the key file holds never reaches an error, the log or the database.
func TestSigningKeyNeverShown(t *testing.T) {
	b := newBox(t)
	b.add(t, "o1", 1)
	k, err := b.key()
	must(t, err)
	seed := k.priv.Seed()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		for _, v := range []any{b.l, b.l.signer} {
			s := fmt.Sprintf(verb, v)
			for _, secret := range [][]byte{seed, storetest.Master} {
				if strings.Contains(s, fmt.Sprintf("%x", secret)) || strings.Contains(s, strings.Trim(fmt.Sprint(secret), "[]")) || strings.Contains(s, string(secret)) {
					t.Errorf("%s prints a key", verb)
				}
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join(b.dir, KeyFile))
	must(t, err)
	if bytes.Contains(raw, seed) {
		t.Error("the key file has the key in the clear")
	}
	must(t, b.st.Backup(context.Background(), filepath.Join(b.dir, "copy.db")))
	db, err := os.ReadFile(filepath.Join(b.dir, "copy.db"))
	must(t, err)
	if bytes.Contains(db, seed) || bytes.Contains(db, raw[keyHeadSize:]) {
		t.Error("the database holds the key")
	}
	// A key sealed for another public key doesn't open.
	s := b.l.signer.(*fileSigner)
	other := make([]byte, ed25519.PublicKeySize)
	_, err = rand.Read(other)
	must(t, err)
	copy(raw[len(keyMagic):], other)
	must(t, os.WriteFile(s.path(KeyFile), raw, 0o600))
	if _, err := s.read(KeyFile); err == nil || strings.Contains(err.Error(), fmt.Sprintf("%x", seed)) {
		t.Errorf("a key under another public key: %v", err)
	}
}
