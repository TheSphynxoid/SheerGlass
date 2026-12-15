package notify

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// fakeResolver answers each lookup with the next answer of its list (the
// last one repeats), and fails a name it does not know. Tests never do
// real DNS.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	calls   int
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	host = normHost(host) // DNS names are case-insensitive
	as, ok := f.answers[host]
	if !ok || len(as) == 0 {
		return nil, errors.New("no such host")
	}
	a := as[0]
	if len(as) > 1 {
		f.answers[host] = as[1:]
	}
	return a, nil
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestBlocked(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "100.100.100.100",
		"169.254.169.254", "fe80::1", "fc00::1", "fd00:ec2::254", "::ffff:10.0.0.1", "224.0.0.1",
		"0.0.0.0", "255.255.255.255",
		// Beyond the brief's list.
		"::1", "::", "0.1.2.3", "172.31.255.255", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"64:ff9b::a00:1", "ff02::1", "100.127.255.255",
		// Fix round 1.
		"64:ff9b:1::1", "64:ff9b:1::5db8:d822", "64:ff9b:1:ffff::1", // local-use NAT64
		"::ffff:0:5db8:d822", "::ffff:0:a00:1", // IPv4-translated
		"::5db8:d822", "::a00:1", "::2", // IPv4-compatible
		"192.0.0.1", "192.0.0.170", "192.0.0.255",
	} {
		if !Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s is not blocked", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "2606:4700::1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "64:ff9b::5db8:d822",
		"::ffff:93.184.216.34", "192.0.1.1", "64:ff9b:2::1"} {
		if Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s is blocked", s)
		}
	}
	if !Blocked(netip.Addr{}) {
		t.Error("the zero address is not blocked")
	}
}

// acceptCounter listens on 127.0.0.1 and counts the connections it
// accepts before a sentinel connection of the test's own.
type acceptCounter struct {
	ln       net.Listener
	mu       sync.Mutex
	accepted []net.Conn
	done     chan struct{}
}

func newAcceptCounter(t *testing.T) *acceptCounter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &acceptCounter{ln: ln, done: make(chan struct{})}
	go func() {
		defer close(a.done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			a.mu.Lock()
			a.accepted = append(a.accepted, c)
			a.mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-a.done
		for _, c := range a.accepted {
			c.Close()
		}
	})
	return a
}

func (a *acceptCounter) port() string {
	_, p, _ := net.SplitHostPort(a.ln.Addr().String())
	return p
}

// before counts the connections accepted before a sentinel: it dials the
// listener itself and waits until the sentinel is accepted. Accepts come
// in order, so every earlier connection is counted.
func (a *acceptCounter) before(t *testing.T) int {
	t.Helper()
	s, err := net.Dial("tcp", a.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The sentinel's local address is the accepted conn's remote one.
	want := s.LocalAddr().String()
	n := -1
	testwait.For(t, "the sentinel connection to be accepted", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		for i, c := range a.accepted {
			if c.RemoteAddr().String() == want {
				n = i
				return true
			}
		}
		return false
	})
	return n
}

func TestEgressRebindRefusedAtDial(t *testing.T) {
	ac := newAcceptCounter(t)
	r := &fakeResolver{answers: map[string][][]netip.Addr{
		"rebind.example.net": {addrs("93.184.216.34"), addrs("127.0.0.1")},
	}}
	e := Egress{Resolver: r}
	ctx := context.Background()
	if err := e.CheckHost(ctx, "rebind.example.net"); err != nil {
		t.Fatalf("save-time check: %v", err)
	}
	c, err := e.DialContext(ctx, "tcp", net.JoinHostPort("rebind.example.net", ac.port()))
	if c != nil {
		c.Close()
		t.Fatal("the dial to a rebound private address opened a connection")
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("dial error = %v; want ErrBlocked", err)
	}
	if r.calls != 2 {
		t.Fatalf("resolver called %d times; want once at save and once at dial", r.calls)
	}
	if n := ac.before(t); n != 0 {
		t.Fatalf("the listener accepted %d connections", n)
	}
}

func TestEgressRefusesMixedAnswers(t *testing.T) {
	// One private answer among public ones refuses the host.
	r := &fakeResolver{answers: map[string][][]netip.Addr{"mixed.example.net": {addrs("93.184.216.34", "10.0.0.1")}}}
	if err := (Egress{Resolver: r}).CheckHost(context.Background(), "mixed.example.net"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v", err)
	}
	// So does a literal private address, with no lookup.
	if err := (Egress{Resolver: r}).CheckHost(context.Background(), "[::1]"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("literal: err = %v", err)
	}
	if r.calls != 1 {
		t.Fatalf("resolver called %d times", r.calls)
	}
}

func TestEgressAllowedHost(t *testing.T) {
	r := &fakeResolver{answers: map[string][][]netip.Addr{"ntfy.internal": {addrs("10.0.0.5")}}}
	e := Egress{Allowed: []string{"ntfy.internal"}, Resolver: r}
	if err := e.CheckHost(context.Background(), "ntfy.internal"); err != nil {
		t.Fatalf("an allowed host was refused: %v", err)
	}
	if err := e.CheckHost(context.Background(), "NTFY.Internal."); err != nil {
		t.Fatalf("an allowed host in another case was refused: %v", err)
	}

	// An allowed name dials its private address.
	ac := newAcceptCounter(t)
	r2 := &fakeResolver{answers: map[string][][]netip.Addr{"relay.internal": {addrs("127.0.0.1")}}}
	e2 := Egress{Allowed: []string{"relay.internal"}, Resolver: r2}
	c, err := e2.DialContext(context.Background(), "tcp", net.JoinHostPort("relay.internal", ac.port()))
	if err != nil {
		t.Fatalf("dial to an allowed host: %v", err)
	}
	c.Close()
	if n := ac.before(t); n != 1 {
		t.Fatalf("accepted %d before the sentinel; want 1", n)
	}
}

func TestEgressNoRedirect(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/self":
			http.Redirect(w, r, "/second", http.StatusFound)
		default:
			io.WriteString(w, "followed")
		}
	}))
	defer srv.Close()
	host, _, _ := net.SplitHostPort(srv.Listener.Addr().String())
	e := Egress{Allowed: []string{host}, Resolver: &fakeResolver{}}
	client := e.HTTPClient(5 * time.Second)

	for _, path := range []string{"/meta", "/self"} {
		hits.Store(0)
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("%s: status %d; want the 302 itself", path, resp.StatusCode)
		}
		if n := hits.Load(); n != 1 {
			t.Fatalf("%s: %d requests; the redirect was followed", path, n)
		}
	}

	// Without the allowance the same server is refused at dial.
	_, err := Egress{Resolver: &fakeResolver{}}.HTTPClient(5 * time.Second).Get(srv.URL + "/meta")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("a private server was reached: %v", err)
	}
	if tr := client.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("the client uses a proxy")
	}
}

func TestBlockedTextNamesSetting(t *testing.T) {
	r := &fakeResolver{answers: map[string][][]netip.Addr{"x.example.net": {addrs("192.168.1.10")}}}
	err := Egress{Resolver: r}.CheckHost(context.Background(), "x.example.net")
	const want = "host x.example.net resolves to a private address; an operator may allow it with the server setting notify.allowed_private_hosts"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v;\nwant %s", err, want)
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatal("the refusal does not wrap ErrBlocked")
	}
}
