package audit

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func (b box) proof(t testing.TB, org string, after int64, limit int, entries bool) Proof {
	t.Helper()
	p, err := b.l.Proof(context.Background(), every(b.st, org), after, limit, entries)
	must(t, err)
	return p
}

// follow goes through the pages of a proof as a machine outside does.
func follow(t testing.TB, b box, h Head, limit int) Head {
	t.Helper()
	for {
		p := b.proof(t, h.Org, h.Seq, limit, true)
		var links []Link
		for _, k := range p.Links {
			must(t, k.Check(h.Org))
			links = append(links, k.Link)
		}
		next, err := Continues(h, links)
		must(t, err)
		if h = next; h.Seq == p.Seq || len(links) == 0 {
			if h.Hash != p.Hash {
				t.Errorf("the proof ends at another hash than the log's")
			}
			return h
		}
	}
}

func TestProofLeadsToTheNewestEntry(t *testing.T) {
	b := newBox(t)
	if p := b.proof(t, "o1", 0, 10, false); p.Seq != 0 || p.Start != GenesisHash || len(p.Links) != 0 || !isHash(p.LogID) {
		t.Errorf("an empty log: %+v", p)
	}
	b.add(t, "o1", 7)
	p := b.proof(t, "o1", 2, 100, false)
	if p.After != 2 || p.Start != b.hashOf(t, "o1", 2) || len(p.Links) != 5 || p.Seq != 7 || p.Hash != b.hashOf(t, "o1", 7) || p.Links[0].Entry+p.Links[0].Salt != "" {
		t.Errorf("after 2: %+v", p)
	}
	for _, limit := range []int{1, 3, 100} {
		h := follow(t, b, Head{LogID: p.LogID, Org: "o1", Seq: 2, Hash: p.Start}, limit)
		if h.Seq != 7 {
			t.Errorf("limit %d: at entry %d", limit, h.Seq)
		}
	}
	if p := b.proof(t, "o1", 99, 10, false); p.Start != "" || len(p.Links) != 0 || p.Seq != 7 {
		t.Errorf("after the end: %+v", p)
	}
	// More than one batch.
	b.add(t, "o2", walkBatch+5)
	follow(t, b, Head{Org: "o2", Hash: GenesisHash}, 5000)
	some := b.st.For(store.NewScope("o1", store.AppSet{IDs: []string{"x"}}))
	if _, err := b.l.Proof(context.Background(), some, 0, 1, true); !errors.Is(err, store.ErrOutOfScope) {
		t.Errorf("for some apps: %v", err)
	}
}

// Neither the content hash nor the salt of the first salted entry after older
// ones is given, whatever is asked.
func TestProofGivesNothingToGuessWith(t *testing.T) {
	b := openBox(t, t.TempDir())
	h := insertV1(t, b.st, GenesisHash, 1, "owner", "x")
	insertV3(t, b.st, h, 2, "x")
	must(t, b.l.Start(context.Background())) // entry 3
	b.add(t, "default", 2)
	salt, err := b.l.salt(context.Background(), "default", 3)
	must(t, err)
	for after := int64(-1); after <= 6; after++ {
		for _, limit := range []int{1, 2, 10} {
			p := b.proof(t, "default", after, limit, true)
			for _, k := range p.Links {
				if k.Seq <= 3 || k.Salt == salt || strings.Contains(k.Entry, SealAction) {
					t.Errorf("after %d, limit %d: entry %d is given", after, limit, k.Seq)
				}
			}
			if after < 3 && (p.After != 3 || p.Start != b.hashOf(t, "default", 3)) {
				t.Errorf("after %d: it begins after %d", after, p.After)
			}
		}
	}
}
