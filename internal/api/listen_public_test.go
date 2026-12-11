package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

func TestCheckPublicListenRefusesWildcardsAndOutsideTheEdge(t *testing.T) {
	const subnet = "172.30.0.0/24"
	for _, addr := range []string{
		"0.0.0.0:7701", ":7701", "[::]:7701", "", "7701",
		"sheerglass.example.net:7701",  // a host name
		"203.0.113.9:7701",             // a public address
		"100.64.0.7:7701",              // the tailnet, not the edge
		"172.31.0.1:7701",              // outside the subnet
		"172.30.0.0:7701",              // the network address
		"172.30.0.255:7701",            // the broadcast address
		"[::1]:7701", "[fd7a::1]:7701", // not IPv4
		"172.30.0.1:0", "172.30.0.1:http", "172.30.0.1:70000", "172.30.0.1", // bad port
	} {
		if err := CheckPublicListen(addr, subnet); err == nil {
			t.Errorf("CheckPublicListen(%q) = nil, want an error", addr)
		}
	}
	if err := CheckPublicListen("172.30.0.1:7701", subnet); err != nil {
		t.Errorf("the gateway: %v", err)
	}
	if err := CheckPublicListen("172.30.0.1:7701", "not a subnet"); err == nil {
		t.Error("a bad edge subnet was accepted")
	}
	err := CheckPublicListen("0.0.0.0:7701", subnet)
	if err == nil || !strings.Contains(err.Error(), "the edge network's gateway address") {
		t.Errorf("the error must name the gateway: %v", err)
	}
}

func TestListenMessagesDoNotRequireTailscale(t *testing.T) {
	for _, addr := range []string{":7700", "0.0.0.0:7700", "[::]:7700"} {
		err := CheckListen(addr)
		if err == nil {
			t.Fatalf("CheckListen(%q) = nil", addr)
		}
		if strings.Contains(err.Error(), "the Tailscale IP") || !strings.Contains(err.Error(), "a private address you choose, such as your Tailscale IP") {
			t.Errorf("CheckListen(%q) = %v", addr, err)
		}
	}
}

// fakeListeners hands out listeners by file descriptor, as the systemd
// environment would.
func fakeListeners(t *testing.T, byFD map[int]string) (func(int, string) (net.Listener, error), map[string]net.Listener) {
	t.Helper()
	made := map[string]net.Listener{}
	return func(fd int, name string) (net.Listener, error) {
		addr, ok := byFD[fd]
		if !ok {
			return nil, errors.New("no such fd")
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { l.Close() })
		made[name] = l
		return l, nil
	}, made
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestListenerPicksSocketsByName(t *testing.T) {
	// Named: the public socket is first, the private second; each name
	// gets its own descriptor.
	act := readActivation(env(map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "2",
		"LISTEN_FDNAMES": PublicSocketName + ":" + PrivateSocketName}), 42)
	mk, made := fakeListeners(t, map[int]string{3: "127.0.0.1:0", 4: "127.0.0.1:0"})
	priv, err := listenerFor(act, mk, PrivateSocketName, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := listenerFor(act, mk, PublicSocketName, "")
	if err != nil {
		t.Fatal(err)
	}
	if priv != made[PrivateSocketName] || pub != made[PublicSocketName] || priv == pub {
		t.Fatalf("sockets not told apart: %v %v", priv, pub)
	}
	// The private name was the second entry: descriptor 4.
	mk4, made4 := fakeListeners(t, map[int]string{4: "127.0.0.1:0"})
	if _, err := listenerFor(act, mk4, PrivateSocketName, ""); err != nil || made4[PrivateSocketName] == nil {
		t.Fatalf("private name did not use fd 4: %v", err)
	}

	// A socket bound elsewhere than the config says is refused, with the hint.
	mk, _ = fakeListeners(t, map[int]string{3: "127.0.0.1:0", 4: "127.0.0.1:0"})
	if _, err := listenerFor(act, mk, PublicSocketName, "172.30.0.1:7701"); err == nil || !strings.Contains(err.Error(), "install-units") {
		t.Errorf("mismatched address: %v", err)
	}

	// A name systemd did not pass is refused, with the hint (a public
	// listener configured without its socket unit installed).
	only := readActivation(env(map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "1", "LISTEN_FDNAMES": PrivateSocketName}), 42)
	if _, err := listenerFor(only, mk, PublicSocketName, ""); err == nil || !strings.Contains(err.Error(), "install-units") {
		t.Errorf("missing public socket: %v", err)
	}

	// No names (an existing box's unit): the legacy path, one socket, fd 3,
	// for the private name only.
	legacy := readActivation(env(map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "1"}), 42)
	mk, made = fakeListeners(t, map[int]string{3: "127.0.0.1:0"})
	if _, err := listenerFor(legacy, mk, PrivateSocketName, ""); err != nil || made[PrivateSocketName] == nil {
		t.Errorf("legacy private: %v", err)
	}
	if _, err := listenerFor(legacy, mk, PublicSocketName, ""); err == nil {
		t.Error("legacy activation served the public name")
	}

	// A names list that does not match the count is not trusted.
	bad := readActivation(env(map[string]string{"LISTEN_PID": "42", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "a"}), 42)
	if _, err := listenerFor(bad, mk, PublicSocketName, ""); err == nil {
		t.Error("a short names list served the public name")
	}

	// Not activated: bind addr.
	l, err := listenerFor(nil, nil, PublicSocketName, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestServeNamedRefusesAWildcard(t *testing.T) {
	err := ServeNamed(context.Background(), PublicSocketName, "0.0.0.0:7701", http.NotFoundHandler())
	if err == nil {
		t.Fatal("a wildcard public address was served")
	}
}

func TestServeNamedServesAndStops(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeNamed(ctx, PublicSocketName, addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	}()
	var res *http.Response
	testwait.ForErr(t, "the listener to answer", func() error {
		res, err = http.Get("http://" + addr)
		return err
	})
	if err != nil || res.StatusCode != 204 {
		t.Fatalf("get: %v %v", res, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCheckPublicListenRequiresTheGateway(t *testing.T) {
	for _, addr := range []string{"172.30.0.2:7701", "172.30.0.3:7701", "172.30.0.4:7701", "172.30.0.200:7701"} {
		if err := CheckPublicListen(addr, "172.30.0.0/24"); err == nil {
			t.Errorf("CheckPublicListen(%q) = nil: only the gateway is the edge gateway", addr)
		}
	}
	if err := CheckPublicListen("10.254.254.1:7701", "10.254.254.0/24"); err != nil {
		t.Error(err)
	}
	if err := CheckPublicListen("10.9.0.1:80", "10.9.0.0/16"); err != nil {
		t.Error(err)
	}
}

// An sg-edge network created before 0.11.1 (a dynamic range and no
// gateway) has its gateway at the first address of that range: Docker 29
// gave 10.254.254.128 on a real box. It is accepted, and only it.
func TestCheckPublicListenAcceptsTheGatewayOfAnOlderEdgeNetwork(t *testing.T) {
	for addr, subnet := range map[string]string{
		"10.254.254.128:7701": "10.254.254.0/24",
		"10.9.128.0:80":       "10.9.0.0/16",
		"172.30.0.4:7701":     "172.30.0.0/29",
	} {
		if err := CheckPublicListen(addr, subnet); err != nil {
			t.Errorf("CheckPublicListen(%q, %s): %v", addr, subnet, err)
		}
	}
	for _, addr := range []string{"10.254.254.127:7701", "10.254.254.129:7701", "10.254.254.192:7701"} {
		if err := CheckPublicListen(addr, "10.254.254.0/24"); err == nil {
			t.Errorf("CheckPublicListen(%q) = nil", addr)
		}
	}
	err := CheckPublicListen("10.254.254.7:7701", "10.254.254.0/24")
	if err == nil || !strings.Contains(err.Error(), "10.254.254.1 on a new box, or 10.254.254.128") ||
		!strings.Contains(err.Error(), "docker network inspect sg-edge") {
		t.Errorf("the error must name both gateways and how to find the real one: %v", err)
	}
}

// A new edge subnet that no longer has public_listen as its gateway is
// refused: the listener would sit outside the network it serves.
func TestSettingsRefuseAnEdgeSubnetThatLeavesPublicListenOutside(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.PublicListen = "10.254.254.1:7701" })
	ctx := context.Background()
	_, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.edge_subnet": "10.9.0.0/24"}), false)
	if err == nil || !strings.Contains(err.Error(), "public_listen") {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.local_port": 18081}), false); err != nil {
		t.Errorf("an unrelated save: %v", err)
	}
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.edge_subnet": "10.254.254.0/24"}), true); err != nil {
		t.Errorf("the same subnet: %v", err)
	}
}
