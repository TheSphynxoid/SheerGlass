package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// publicServer is the public listener as sheerglassd serves it (the entry,
// its body bounds, the public routes), trusting this host as its proxy.
func publicServer(t *testing.T, f *fixture) *httptest.Server {
	t.Helper()
	h := BoundBodies(entryFor("direct", "sg.example.net", "127.0.0.1").Wrap(NewServer(f.srv.Service(), PublicSurface(nil)).Handler()))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func heapInUse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse
}

// Sign-ins sent short of their end hold little: what a stranger's sign-in
// reads is bounded, one address keeps only a few waiting at once (the rest
// are answered at once), and each waits only so long. Meanwhile a real
// sign-in from elsewhere gets in.
func TestHalfSentSignInsHoldLittle(t *testing.T) {
	f, clock := signInFixture(t)
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	srv := publicServer(t, f)
	addr := strings.TrimPrefix(srv.URL, "http://")

	before := heapInUse()
	const n = 700
	var mu sync.Mutex
	var conns []net.Conn
	done := 0
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	for i := range n {
		go func() {
			defer func() { mu.Lock(); done++; mu.Unlock() }()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			// 4 MB announced, a little sent: past the cap on every other
			// connection, short of it (and then nothing) on the rest.
			sent := 32 << 10
			if i%2 == 0 {
				sent = 512 << 10
			}
			fmt.Fprintf(c, "POST /v1/signin HTTP/1.1\r\nHost: sg.example.net\r\nX-Forwarded-For: 203.0.113.7\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", 4<<20)
			_, _ = c.Write(bytes.Repeat([]byte(" "), sent))
			_, _ = io.ReadAll(c)
		}()
	}
	// Every one is answered but those the address may keep waiting.
	testwait.For(t, "the half-sent sign-ins to be answered, but a few", func() bool {
		publicBodies.mu.Lock()
		waiting := publicBodies.total
		publicBodies.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		return waiting <= maxBodiesPerClient && done >= n-waiting
	})
	if grew := int64(heapInUse()) - int64(before); grew > 32<<20 {
		t.Errorf("with the sign-ins waiting, the heap grew %d MB", grew>>20)
	}
	b, _ := json.Marshal(SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/signin", bytes.NewReader(b))
	req.Header.Set("X-Forwarded-For", "198.51.100.4")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("a real sign-in meanwhile: %d %s", res.StatusCode, raw)
	}
}

// A stranger's body that stops coming is cut once its time is up, and its
// place is free again.
func TestStalledBodyIsCut(t *testing.T) {
	f, _ := signInFixture(t)
	was := strangerBodyTimeout
	strangerBodyTimeout = 200 * time.Millisecond
	t.Cleanup(func() { strangerBodyTimeout = was })
	srv := publicServer(t, f)
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /v1/signin HTTP/1.1\r\nHost: sg.example.net\r\nX-Forwarded-For: 203.0.113.8\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
	answered := make(chan struct{})
	go func() { _, _ = io.ReadAll(c); close(answered) }()
	testwait.For(t, "the stalled body to be cut", func() bool {
		select {
		case <-answered:
			return true
		default:
			return false
		}
	})
	publicBodies.mu.Lock()
	defer publicBodies.mu.Unlock()
	if publicBodies.by["203.0.113.8"] != 0 {
		t.Errorf("its place is still taken: %d", publicBodies.by["203.0.113.8"])
	}
}
