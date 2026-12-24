package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	api := NewServer(f.srv.Service(), PublicSurface(nil))
	e := entryFor("direct", "sg.example.net", "127.0.0.1")
	e.SignedIn = api.SignedIn
	h := BoundBodies(e.Wrap(api.Handler()))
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
		return waiting <= maxBodiesPerAddr && done >= n-waiting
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
	if publicBodies.by["a:203.0.113.8/32"] != 0 {
		t.Errorf("its place is still taken: %d", publicBodies.by["a:203.0.113.8/32"])
	}
}

// halfSend opens a sign-in from client, with headers extra, that announces
// 4 MB and sends one byte; it returns the connection and a channel closed
// once the server answered or closed it.
func halfSend(t *testing.T, addr, client, extra string) (net.Conn, chan struct{}) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "POST /v1/signin HTTP/1.1\r\nHost: sg.example.net\r\nX-Forwarded-For: %s\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n{", client, extra, 4<<20)
	done := make(chan struct{})
	go func() { _, _ = io.ReadAll(c); close(done) }()
	return c, done
}

// Strangers that hold every place they may (16 addresses of as many
// networks, each sending more bodies than it may, a cookie that is no
// session among them) leave room: a signed-in write from one of their
// addresses, and a sign-in from another network, go through.
func TestStrangersLeaveRoom(t *testing.T) {
	f, clock := signInFixture(t)
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	acc := putMember(t, f.st, org, "olive", RoleAdmin, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read", "deploy", "secrets", "write"}, time.Time{})
	srv := publicServer(t, f)
	addr := strings.TrimPrefix(srv.URL, "http://")
	var mu sync.Mutex
	answered := 0
	const each = 20
	for i := range 16 {
		client := fmt.Sprintf("203.0.%d.7", i)
		for k := range each {
			extra := ""
			if k%2 == 0 {
				extra = "Cookie: sg_session=x\r\n"
			}
			_, done := halfSend(t, addr, client, extra)
			go func() {
				<-done
				mu.Lock()
				answered++
				mu.Unlock()
			}()
		}
	}
	testwait.For(t, "every stranger's body to wait or be refused", func() bool {
		publicBodies.mu.Lock()
		waiting := publicBodies.total
		publicBodies.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		return waiting+answered == 16*each
	})
	publicBodies.mu.Lock()
	waiting := publicBodies.total
	publicBodies.mu.Unlock()
	if waiting > 16*maxBodiesPerAddr {
		t.Errorf("16 addresses keep %d bodies waiting", waiting)
	}

	// A signed-in write from an address that holds all it may.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/apps/galerie/secrets/ROOMY", strings.NewReader(`{"value":"x"}`))
	req.Header.Set("X-Forwarded-For", "203.0.0.7")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode >= 300 {
		t.Errorf("a signed-in write: %d %s", res.StatusCode, raw)
	}
	// A sign-in from another network.
	b, _ := json.Marshal(SignInBody{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now())})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/v1/signin", bytes.NewReader(b))
	req.Header.Set("X-Forwarded-For", "198.51.100.4")
	req.Header.Set("Content-Type", "application/json")
	if res, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("a sign-in from another network: %d %s", res.StatusCode, raw)
	}
}

// A network keeps only so many bodies waiting, whatever its addresses, but a
// network that keeps none gets a place even once the others hold all theirs.
func TestStrangerPlacesByNetwork(t *testing.T) {
	g := &bodyGate{by: map[string]int{}}
	take := func(client string) bool {
		_, ok := g.take(netip.MustParseAddr(client))
		return ok
	}
	n := 0
	for i := range 255 {
		if take(fmt.Sprintf("192.0.2.%d", i+1)) {
			n++
		}
	}
	if n != maxBodiesPerNet {
		t.Errorf("one /24 keeps %d, want %d", n, maxBodiesPerNet)
	}
	n = 0
	for i := range 300 {
		if take(fmt.Sprintf("2001:db8:7:%x::1", i)) {
			n++
		}
	}
	if n != maxBodiesPerNet {
		t.Errorf("one IPv6 /48 keeps %d, want %d", n, maxBodiesPerNet)
	}
	// Fill to the soft bound from many networks.
	for i := 0; g.total < maxBodies; i++ {
		take(fmt.Sprintf("10.%d.%d.1", i/256, i%256))
	}
	if !take("198.51.100.4") {
		t.Error("a network that keeps none got no place past the soft bound")
	}
	if take("198.51.100.5") {
		t.Error("a network that keeps one got a second past the soft bound")
	}
}
