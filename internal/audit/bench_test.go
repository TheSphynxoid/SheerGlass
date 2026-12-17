package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// BenchmarkAppend is what one entry costs, written by one and by several at
// once, to three logs.
func BenchmarkAppend(b *testing.B) {
	for _, writers := range []int{1, 8} {
		for _, signed := range []bool{false, true} {
			b.Run(fmt.Sprintf("writers=%d/signed=%v", writers, signed), func(b *testing.B) {
				dir := b.TempDir()
				st, err := storetest.Open(b, filepath.Join(dir, "state.db"))
				if err != nil {
					b.Fatal(err)
				}
				defer st.Close()
				l := New(st)
				if signed {
					l = New(st, WithSigner(FileSigner(dir, storetest.Master)))
					if err := l.Start(context.Background()); err != nil {
						b.Fatal(err)
					}
				}
				b.ResetTimer()
				var wg sync.WaitGroup
				for w := range writers {
					wg.Go(func() {
						for i := w; i < b.N; i += writers {
							if _, err := l.Append(context.Background(), Entry{OrgID: fmt.Sprint("o", i%3), Actor: "owner", Action: "spec.put",
								Target: "galerie", Data: map[string]any{"n": i, "k": "v"}}); err != nil {
								b.Error(err)
								return
							}
						}
					})
				}
				wg.Wait()
			})
		}
	}
}

// BenchmarkCheck is what a check costs for each entry, and for each move of the
// key.
func BenchmarkCheck(b *testing.B) {
	ctx := context.Background()
	const entries, moves = 20000, 200
	box := newBox(b)
	for range moves {
		must(b, box.st.Tx(ctx, func(tx *store.Store) error {
			in := box.l.In(tx)
			for range entries / moves {
				if _, err := in.Append(ctx, Entry{OrgID: "o1", Actor: "owner", Action: "spec.put", Target: "galerie", Data: map[string]any{"k": "v"}}); err != nil {
					return err
				}
			}
			return nil
		}))
		box.move(b)
	}
	for b.Loop() {
		if r, err := box.forgetful().l.CheckAll(ctx, 0); err != nil || len(r.Problems) > 0 {
			b.Fatal(r, err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/entries, "µs/entry")
}
