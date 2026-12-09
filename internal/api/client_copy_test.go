package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// CopyOut as an agent waits for the approval, then sends the same request
// with the ticket.
func TestClientCopyOutWaitsForApproval(t *testing.T) {
	var gets, polls atomic.Int32
	var sent atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/apps/web/volumes/data/files", func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		if id := r.Header.Get("Approval"); id != "" {
			sent.Store(id)
			w.Header().Set(HeaderCopyKind, CopyFile)
			io.WriteString(w, "file body")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"approval_required","approval_id":"h1","approval_url":"https://sg.example.com/approvals/h1"}`)
	})
	mux.HandleFunc("GET /v1/approvals/h1", func(w http.ResponseWriter, r *http.Request) {
		state := "pending"
		if polls.Add(1) >= 2 {
			state = "approved"
		}
		io.WriteString(w, `{"id":"h1","state":"`+state+`"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient(srv.URL, "tok")

	// Without a writer the 403 is the error, as before.
	_, _, err := c.CopyOut(context.Background(), "web", "data", "/x", 0)
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != 403 || polls.Load() != 0 {
		t.Fatalf("no wait: %v (polls %d)", err, polls.Load())
	}

	var out strings.Builder
	c.ApprovalWait, c.ApprovalPoll = &out, 5*time.Millisecond
	gets.Store(0)
	body, kind, err := c.CopyOut(context.Background(), "web", "data", "/x", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	b, _ := io.ReadAll(body)
	if string(b) != "file body" || kind != CopyFile {
		t.Errorf("got %q (%s)", b, kind)
	}
	if out.String() != "approval needed: https://sg.example.com/approvals/h1\n" {
		t.Errorf("printed %q", out.String())
	}
	if sent.Load() != "h1" || gets.Load() != 2 {
		t.Errorf("approval %v, gets %d", sent.Load(), gets.Load())
	}
}
