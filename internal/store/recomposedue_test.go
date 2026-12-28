package store

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A change that could not be composed is due until a recompose that began
// after it succeeds: a mark made while one ran keeps the node due, and the
// marks are in the database, so a restart forgets none.
func TestRecomposeDue(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, id := range []string{"n1", "n2"} {
		if err := s.UpsertNode(ctx, Node{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.RecomposeDue(ctx, "n1"); err != nil || n != 0 {
		t.Fatalf("default = %d %v", n, err)
	}
	if err := s.MarkRecomposeDue(ctx, "n1"); err != nil {
		t.Fatal(err)
	}
	seen, err := s.RecomposeDue(ctx, "n1")
	if err != nil || seen == 0 {
		t.Fatalf("after a mark = %d %v", seen, err)
	}
	// Marked again while a recompose that saw the first mark ran.
	if err := s.MarkRecomposeDue(ctx, "n1"); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearRecomposeDue(ctx, "n1", seen); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.RecomposeDueNodes(ctx); err != nil || !slices.Equal(ids, []string{"n1"}) {
		t.Fatalf("due = %v %v, want n1 still", ids, err)
	}
	now, err := s.RecomposeDue(ctx, "n1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ClearRecomposeDue(ctx, "n1", now); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.RecomposeDueNodes(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("due = %v %v, want none", ids, err)
	}
	if err := s.MarkRecomposeDue(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown node: %v", err)
	}
	if _, err := s.RecomposeDue(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown node: %v", err)
	}
}
