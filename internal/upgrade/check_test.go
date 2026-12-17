package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckFilesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 16, 9, 0, 0, 123, time.UTC)
	p := filepath.Join(dir, "check-request.json")
	if _, err := ReadCheckRequest(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	if err := WriteCheckRequest(p, CheckRequest{AskedAt: at}); err != nil {
		t.Fatal(err)
	}
	if r, err := ReadCheckRequest(p); err != nil || !r.AskedAt.Equal(at) {
		t.Fatalf("%+v, %v", r, err)
	}
	p = filepath.Join(dir, "check.json")
	in := CheckRun{StartedAt: at, EndedAt: at.Add(time.Second), Failed: true}
	if err := WriteCheckRun(p, in); err != nil {
		t.Fatal(err)
	}
	if r, err := ReadCheckRun(p); err != nil || *r != in {
		t.Fatalf("%+v, %v", r, err)
	}
	// A file that names no time says nothing.
	for _, body := range []string{`{}`, `garbage`, `{"started_at":5}`} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if r, err := ReadCheckRun(p); err == nil {
			t.Errorf("%s: %+v", body, r)
		}
		if r, err := ReadCheckRequest(p); err == nil {
			t.Errorf("%s: %+v", body, r)
		}
	}
}
