package api

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// sendHeaders opens a connection to the fixture's server and sends the
// headers of method path with token, announcing a body of n bytes, and waits
// for the server to ask for the body (100 Continue): it was let in at its
// headers. The caller sends the body with send, and reads the answer.
func sendHeaders(t *testing.T, f *fixture, token, method, path string, n int) (send func(body string) *http.Response) {
	t.Helper()
	u, err := url.Parse(f.http.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n",
		method, path, u.Host, token, n)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "100") {
		t.Fatalf("the server did not ask for the body: %q, %v", line, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	return func(body string) *http.Response {
		t.Helper()
		if _, err := c.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
}

// A request is judged again once its body is in: a token revoked, a member
// removed or an access narrowed while the body was coming is refused, and
// nothing is written.
func TestWriteJudgedWhenItsBodyIsIn(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	sc := allApps(f.st, org)
	body := `{"value":"afterwards"}`
	cases := []struct {
		name   string
		change func(account, token string)
		want   int
	}{
		{"its token revoked", func(account, token string) {
			if _, err := sc.RevokeTokens(ctx, account); err != nil {
				t.Fatal(err)
			}
		}, http.StatusUnauthorized},
		{"its member removed", func(account, _ string) {
			if err := sc.RemoveMember(ctx, account); err != nil {
				t.Fatal(err)
			}
		}, http.StatusForbidden},
		{"its access narrowed", func(account, _ string) {
			if err := sc.SetMember(ctx, account, string(RoleViewer), "owner"); err != nil {
				t.Fatal(err)
			}
		}, http.StatusForbidden},
	}
	for i, c := range cases {
		acc := putMember(t, f.st, org, fmt.Sprintf("held%d", i), RoleAdmin, false)
		tok := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read", "deploy", "secrets", "write"}, time.Time{})
		name := fmt.Sprintf("LATE_%d", i)
		send := sendHeaders(t, f, tok, "PUT", "/v1/apps/galerie/secrets/"+name, len(body))
		c.change(acc.ID, tok)
		res := send(body)
		res.Body.Close()
		if res.StatusCode != c.want && !(c.want == http.StatusForbidden && res.StatusCode == http.StatusUnauthorized) {
			t.Errorf("%s: %d, want %d", c.name, res.StatusCode, c.want)
		}
		if names, err := f.vault.List(ctx, sc, "galerie"); err != nil || containsName(names, name) {
			t.Errorf("%s: the secret was set (%v)", c.name, err)
		}
	}
	// Unchanged, it goes through.
	acc := putMember(t, f.st, org, "steady", RoleAdmin, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read", "deploy", "secrets", "write"}, time.Time{})
	res := sendHeaders(t, f, tok, "PUT", "/v1/apps/galerie/secrets/ON_TIME", len(body))(body)
	res.Body.Close()
	if res.StatusCode >= 300 {
		t.Errorf("an unchanged request: %d", res.StatusCode)
	}
	_ = store.ErrNotFound
}

func containsName[T any](list []T, name string) bool {
	return strings.Contains(fmt.Sprint(list), name)
}
