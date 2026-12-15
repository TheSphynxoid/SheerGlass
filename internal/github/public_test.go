package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testnet"
)

// TestMain keeps this package's tests off GitHub: http.DefaultTransport
// (which a Client given no HTTP uses) refuses every GitHub host before any
// packet leaves.
func TestMain(m *testing.M) {
	testnet.RefuseGitHub()
	os.Exit(m.Run())
}

func TestNoRealGitHubInTests(t *testing.T) {
	_, _, _, err := (&Client{API: "https://api.github.com"}).RepoIDs(context.Background(), "acme/shop")
	if err == nil || !strings.Contains(err.Error(), "real GitHub host") {
		t.Errorf("RepoIDs against api.github.com: err = %v, want the test transport's refusal", err)
	}
}

// fakeAPI answers GET /repos/acme/shop with status and body, and counts
// the requests, checking each is unauthenticated.
func fakeAPI(t *testing.T, status int, body string) (*httptest.Server, *int) {
	t.Helper()
	n := 0
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.Method != http.MethodGet || r.URL.Path != "/repos/acme/shop" {
			t.Errorf("request %s %s, want GET /repos/acme/shop", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("the lookup sent an Authorization header")
		}
		if r.Header.Get("User-Agent") == "" {
			t.Error("the lookup sent no User-Agent (GitHub requires one)")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(hs.Close)
	return hs, &n
}

func TestRepoIDsPublic(t *testing.T) {
	b, err := os.ReadFile("testdata/repo-public.json")
	if err != nil {
		t.Fatal(err)
	}
	hs, n := fakeAPI(t, http.StatusOK, string(b))
	repo, owner, found, err := (&Client{API: hs.URL, HTTP: hs.Client()}).RepoIDs(context.Background(), "acme/shop")
	if err != nil || !found || repo != "812345678" || owner != "98765432" {
		t.Errorf("RepoIDs = %q, %q, %v, %v; want 812345678, 98765432, true, nil", repo, owner, found, err)
	}
	if *n != 1 {
		t.Errorf("%d requests, want 1", *n)
	}
}

func TestRepoIDsPrivateIsNotFound(t *testing.T) {
	hs, _ := fakeAPI(t, http.StatusNotFound, `{"message":"Not Found","documentation_url":"https://docs.github.com/rest"}`)
	repo, owner, found, err := (&Client{API: hs.URL, HTTP: hs.Client()}).RepoIDs(context.Background(), "acme/shop")
	if err != nil || found || repo != "" || owner != "" {
		t.Errorf("RepoIDs on a 404 = %q, %q, %v, %v; want \"\", \"\", false, nil", repo, owner, found, err)
	}
}

func TestRepoIDsErrors(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"server error":   {http.StatusInternalServerError, `{"message":"boom"}`},
		"rate limited":   {http.StatusForbidden, `{"message":"API rate limit exceeded"}`},
		"not json":       {http.StatusOK, `<html>`},
		"no ids":         {http.StatusOK, `{"full_name":"acme/shop"}`},
		"no owner id":    {http.StatusOK, `{"id":1,"owner":{"login":"acme"}}`},
		"negative id":    {http.StatusOK, `{"id":-1,"owner":{"id":2}}`},
		"fractional id":  {http.StatusOK, `{"id":1.5,"owner":{"id":2}}`},
		"string id":      {http.StatusOK, `{"id":"1","owner":{"id":2}}`},
		"moved for good": {http.StatusMovedPermanently, ``},
	} {
		t.Run(name, func(t *testing.T) {
			hs, _ := fakeAPI(t, c.status, c.body)
			repo, owner, found, err := (&Client{API: hs.URL, HTTP: hs.Client()}).RepoIDs(context.Background(), "acme/shop")
			if err == nil || found || repo != "" || owner != "" {
				t.Errorf("RepoIDs = %q, %q, %v, %v; want an error", repo, owner, found, err)
			}
		})
	}
}

func TestRepoIDsRefusesABadName(t *testing.T) {
	hs, n := fakeAPI(t, http.StatusOK, `{}`)
	c := &Client{API: hs.URL, HTTP: hs.Client()}
	for _, name := range []string{"", "acme", "acme/shop/x", "../x", "acme/..", "acme/shop?x=1", "acme/sh op", "/shop", "acme/"} {
		if _, _, _, err := c.RepoIDs(context.Background(), name); err == nil {
			t.Errorf("RepoIDs(%q): no error", name)
		}
	}
	if *n != 0 {
		t.Errorf("%d requests for bad names, want none", *n)
	}
}

// A renamed repository: GitHub answers its old name with a redirect to
// /repositories/<id> on the same host, which is followed.
func TestRepoIDsFollowsARename(t *testing.T) {
	b, err := os.ReadFile("testdata/repo-public.json")
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/old-shop":
			http.Redirect(w, r, "/repositories/812345678", http.StatusMovedPermanently)
		case "/repositories/812345678":
			w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(hs.Close)
	repo, owner, found, err := (&Client{API: hs.URL, HTTP: hs.Client()}).RepoIDs(context.Background(), "acme/old-shop")
	if err != nil || !found || repo != "812345678" || owner != "98765432" {
		t.Errorf("RepoIDs = %q, %q, %v, %v; want the renamed repo's ids", repo, owner, found, err)
	}
}

// A redirect to another host is not followed.
func TestRepoIDsRefusesARedirectElsewhere(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the redirect to another host was followed")
		w.Write([]byte(`{"id":1,"owner":{"id":2}}`))
	}))
	t.Cleanup(other.Close)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/repositories/1", http.StatusMovedPermanently)
	}))
	t.Cleanup(hs.Close)
	if _, _, found, err := (&Client{API: hs.URL, HTTP: hs.Client()}).RepoIDs(context.Background(), "acme/shop"); err == nil || found {
		t.Errorf("RepoIDs through a redirect elsewhere: found %v, err %v; want an error", found, err)
	}
}
