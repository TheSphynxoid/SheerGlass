package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// The tailnet's fixtures: sg-tailnet's address on sg-edge, the box's own
// device and tailnet, and a device of it.
var (
	tailnetIP = netip.MustParseAddr("10.9.0.6")
	selfV4    = netip.MustParseAddr("100.64.0.1")
	selfV6    = netip.MustParseAddr("fd7a:115c:a1e0::1")
	aliceV4   = netip.MustParseAddr("100.64.0.2")
	aliceV6   = netip.MustParseAddr("fd7a:115c:a1e0::2")
)

const (
	routeT     = "t.example.net"
	tailSuffix = "tn.example.net"
	tokT       = "tok-T-0123456789"
)

// recordedCall is what the fake LocalAPI was sent.
type recordedCall struct {
	method, path, query, host string
	headers                   []string
	body                      int64
	chunked                   bool
	uid                       int // the caller's uid where the system tells it, else -1
}

// fakeLocalAPI is tailscaled's LocalAPI on a unix socket in a volume's
// directory laid out as the agent finds it: <root>/volumes/<org>/_platform/tailnetrun.
type fakeLocalAPI struct {
	dataRoot, dir string

	mu     sync.Mutex
	calls  []recordedCall
	whois  map[string]string // by addr, the body of a 200
	status string            // the body of status's 200
	prefs  string            // the body of prefs's 200
	code   int               // when set, every answer's status, with the body
	hang   bool              // every request waits for its client to go
	asked  chan string       // the path of each request, when someone listens
	uidOf  func(*http.Request) int
}

// shortTemp is a temporary folder with a short path (a unix socket's path
// has at most about 100 bytes).
func shortTemp(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sgt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newFakeLocalAPI(t *testing.T) *fakeLocalAPI {
	t.Helper()
	root := shortTemp(t)
	dir := filepath.Join(root, "volumes", "d", "_platform", "tailnetrun")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeLocalAPI{dataRoot: root, dir: dir, whois: map[string]string{}, status: selfStatus("Running", tailSuffix),
		prefs: `{"ControlURL":"https://hs.example.net","WantRunning":true,"Hostname":"sheerglass-box"}`}
	sock := filepath.Join(dir, ingress.TailnetSocket)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// As tailscaled makes it: anybody may connect; the uid decides what it may do.
	os.Chmod(sock, 0o666)
	type uidKey struct{}
	srv := &http.Server{Handler: f, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, uidKey{}, peerUID(c))
	}}
	f.uidOf = func(r *http.Request) int { u, _ := r.Context().Value(uidKey{}).(int); return u }
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return f
}

func (f *fakeLocalAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var hs []string
	for k := range r.Header {
		hs = append(hs, k)
	}
	slices.Sort(hs)
	n, _ := io.Copy(io.Discard, r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, recordedCall{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, host: r.Host, headers: hs,
		body: n, chunked: slices.Contains(r.TransferEncoding, "chunked"), uid: f.uidOf(r)})
	code, hang, asked := f.code, f.hang, f.asked
	body := f.status
	if r.URL.Path == "/localapi/v0/prefs" {
		body = f.prefs
	}
	if r.URL.Path == "/localapi/v0/whois" {
		b, ok := f.whois[r.URL.Query().Get("addr")]
		body = b
		if !ok && code == 0 {
			code, body = http.StatusNotFound, "no match for IP:port"
		}
	}
	f.mu.Unlock()
	if asked != nil {
		asked <- r.URL.Path
	}
	if hang {
		<-r.Context().Done()
		return
	}
	if code != 0 {
		w.WriteHeader(code)
	}
	io.WriteString(w, body)
}

func (f *fakeLocalAPI) set(fn func(f *fakeLocalAPI)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeLocalAPI) whoisCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.path == "/localapi/v0/whois" {
			n++
		}
	}
	return n
}

func (f *fakeLocalAPI) allCalls() []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeLocalAPI) client() *tailnetClient { return newTailnetClient(f.dataRoot, f.dir) }

// selfStatus is the body of status?peers=false for the box's own device.
func selfStatus(state, suffix string) string {
	b, _ := json.Marshal(map[string]any{
		"BackendState": state, "TailscaleIPs": []string{selfV4.String(), selfV6.String()},
		"Self":           map[string]any{"ID": "nSELF", "DNSName": "sheerglass-box." + suffix + ".", "TailscaleIPs": []string{selfV4.String(), selfV6.String()}},
		"CurrentTailnet": map[string]any{"Name": "example", "MagicDNSSuffix": suffix, "MagicDNSEnabled": true},
		"MagicDNSSuffix": suffix,
	})
	return string(b)
}

// device is a WhoIs answer for a device of the tailnet suffix, named name.
type device struct {
	id, name string
	addrs    []netip.Addr
	tags     []string
	sharee   bool
	sharer   int64
	noHost   bool
}

func (d device) json() string {
	addrs := []string{}
	for _, a := range d.addrs {
		addrs = append(addrs, netip.PrefixFrom(a, a.BitLen()).String())
	}
	node := map[string]any{"ID": 2, "StableID": d.id, "Name": d.name, "User": 1, "Addresses": addrs, "ComputedName": strings.Split(d.name, ".")[0]}
	if len(d.tags) > 0 {
		node["Tags"] = d.tags
		node["User"] = 2147455555
	}
	if d.sharer != 0 {
		node["Sharer"] = d.sharer
	}
	if !d.noHost {
		hi := map[string]any{"Hostname": "laptop", "OS": "linux"}
		if d.sharee {
			hi["ShareeNode"] = true
		}
		node["Hostinfo"] = hi
	}
	b, _ := json.Marshal(map[string]any{"Node": node, "UserProfile": map[string]any{"ID": 1, "LoginName": "alice", "DisplayName": "alice"}, "CapMap": nil})
	return string(b)
}

// alice is a person's device of the box's tailnet.
func alice() device {
	return device{id: "nALICE", name: "alice-laptop." + tailSuffix + ".", addrs: []netip.Addr{aliceV4, aliceV6}}
}

// tailnetTable is the verifier's table with sg-tailnet as a peer and
// routeT: a tailnet entry alone, and (routeA) a tailnet entry with a token.
func tailnetTable() *model.VerifyTable {
	tab := table()
	tab.Peers = append(tab.Peers, ingress.TailnetName)
	tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true}}
	return tab
}

// newTailnetVerifier is a verifier of tab whose tailnet asks f.
func newTailnetVerifier(t *testing.T, tab *model.VerifyTable, f *fakeLocalAPI) (*Verifier, *fakePeers, *clock.Fake) {
	t.Helper()
	v, p, clk := newTestVerifier(t, tab)
	p.set(ingress.TailnetName, tailnetIP)
	v.refresh(context.Background())
	v.setEdge(testEdge)
	v.setTailnet(f.client())
	return v, p, clk
}

// tailReq is a check of routeT from the tailnet edge for the device at
// peer, with the headers h over those.
func tailReq(peer netip.Addr, h map[string]string) *http.Request {
	base := map[string]string{"Sg-Route": routeT, "Sg-Via": "entry", "Sg-Client": peer.String(), "Sg-Peer": peer.String()}
	for k, v := range h {
		base[k] = v
	}
	return req(tailnetIP, base)
}

// The client sends tailscaled three requests and no other: GET of whois with
// the address alone, GET of status without peers, and GET of prefs without
// a query, with no body and no
// header but Host (local-tailscaled.sock, which the LocalAPI wants). On
// Linux as root, it asks as tailnetUID: a root caller may change
// tailscaled's settings.
func TestWhoIsOnlyGets(t *testing.T) {
	f := newFakeLocalAPI(t)
	f.set(func(f *fakeLocalAPI) {
		f.whois[aliceV4.String()] = alice().json()
		f.whois[aliceV6.String()] = alice().json()
	})
	c := f.client()
	ctx := context.Background()
	if _, err := c.WhoIs(ctx, aliceV4); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WhoIs(ctx, aliceV6); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Self(ctx); err != nil {
		t.Fatal(err)
	}
	// And through the verifier, as checks make them.
	v, _, _ := newTailnetVerifier(t, tailnetTable(), f)
	wantCode(t, v, "alice", tailReq(aliceV4, nil), 200)
	wantCode(t, v, "a stranger", tailReq(netip.MustParseAddr("100.64.0.99"), nil), 403)

	calls := f.allCalls()
	if len(calls) < 5 {
		t.Fatalf("%d calls", len(calls))
	}
	wantUID := os.Geteuid()
	if wantUID == 0 {
		wantUID = tailnetUID
	}
	for _, c := range calls {
		what := fmt.Sprintf("%s %s?%s", c.method, c.path, c.query)
		if c.method != http.MethodGet {
			t.Errorf("%s: not a GET", what)
		}
		switch c.path {
		case "/localapi/v0/whois":
			if !strings.HasPrefix(c.query, "addr=") || strings.Contains(c.query, "&") {
				t.Errorf("%s: whois asks with more than the address", what)
			}
		case "/localapi/v0/status":
			if c.query != "peers=false" {
				t.Errorf("%s: status asks for more than the device itself", what)
			}
		case "/localapi/v0/prefs":
			if c.query != "" {
				t.Errorf("%s: prefs asks with a query", what)
			}
		default:
			t.Errorf("%s: a request of neither path", what)
		}
		if c.host != "local-tailscaled.sock" {
			t.Errorf("%s: Host %q", what, c.host)
		}
		if len(c.headers) != 0 {
			t.Errorf("%s: headers %v besides Host", what, c.headers)
		}
		if c.body != 0 || c.chunked {
			t.Errorf("%s: a body", what)
		}
		if c.uid >= 0 && c.uid != wantUID {
			t.Errorf("%s: asked as uid %d, want %d", what, c.uid, wantUID)
		}
	}
	if os.Geteuid() != os.Getuid() {
		t.Error("the process's uid changed")
	}
}

// A device shared into the tailnet, or one of a person the box's device is
// shared to, is no member of it: refused, as is a device whose answer
// can't tell (no Hostinfo).
func TestSharedInPeerRefused(t *testing.T) {
	f := newFakeLocalAPI(t)
	v, _, _ := newTailnetVerifier(t, tailnetTable(), f)
	put := func(d device) { f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = d.json() }) }
	put(alice())
	wantCode(t, v, "alice", tailReq(aliceV4, nil), 200)
	for what, d := range map[string]device{
		"a sharee node":         func() device { d := alice(); d.sharee = true; return d }(),
		"a node with a sharer":  func() device { d := alice(); d.sharer = 7; return d }(),
		"a node with no host":   func() device { d := alice(); d.noHost = true; return d }(),
		"shared with its tags":  func() device { d := alice(); d.sharee = true; d.tags = []string{"tag:ci"}; return d }(),
		"tagged, with a sharer": func() device { d := alice(); d.sharer = 9; d.tags = []string{"tag:ci"}; return d }(),
	} {
		put(d)
		tab := tailnetTable()
		tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, TailnetTags: []string{"tag:ci"}}}
		v.Update(tab, vKey)
		wantCode(t, v, what, tailReq(aliceV4, nil), 403)
	}
}

// A device WhoIs does not find (404), the box's own device, and one whose
// answer is not about the address asked are refused.
func TestUnknownTailnetPeerRefused(t *testing.T) {
	f := newFakeLocalAPI(t)
	v, _, _ := newTailnetVerifier(t, tailnetTable(), f)
	wantCode(t, v, "not found", tailReq(aliceV4, nil), 403)
	// Its addresses alone tell it: the id is another (the id's own case is below).
	self := device{id: "nBOX", name: "sheerglass-box." + tailSuffix + ".", addrs: []netip.Addr{selfV4, selfV6}, tags: []string{"tag:sgingress"}}
	f.set(func(f *fakeLocalAPI) { f.whois[selfV4.String()] = self.json() })
	tab := tailnetTable()
	tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, TailnetTags: []string{"tag:sgingress"}}}
	v.Update(tab, vKey)
	wantCode(t, v, "the box's own device", tailReq(selfV4, nil), 403)
	other := alice()
	other.addrs = []netip.Addr{netip.MustParseAddr("100.64.0.3")}
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = other.json() })
	wantCode(t, v, "an answer about another address", tailReq(aliceV4, nil), 403)
	same := alice()
	same.id = "nSELF"
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = same.json() })
	wantCode(t, v, "an answer with the box's device's id", tailReq(aliceV4, nil), 403)
}

// A device of another tailnet is refused, whatever its tags; one whose
// name is not one label under the box's suffix too.
func TestOtherTailnetRefused(t *testing.T) {
	f := newFakeLocalAPI(t)
	tab := tailnetTable()
	tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, TailnetTags: []string{"tag:ci"}}}
	v, _, _ := newTailnetVerifier(t, tab, f)
	for what, name := range map[string]string{
		"another tailnet":          "laptop.other.ts.net.",
		"a suffix that ends alike": "laptop.x" + tailSuffix + ".",
		"two labels":               "a.laptop." + tailSuffix + ".",
		"no label":                 tailSuffix + ".",
		"no final dot":             "laptop." + tailSuffix,
		"the suffix alone":         "." + tailSuffix + ".",
	} {
		for _, tags := range [][]string{nil, {"tag:ci"}} {
			d := alice()
			d.name, d.tags = name, tags
			f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = d.json() })
			wantCode(t, v, fmt.Sprintf("%s, tags %v", what, tags), tailReq(aliceV4, nil), 403)
		}
	}
	d := alice()
	d.name, d.tags = "Alice-Laptop.TN.Example.NET.", []string{"tag:ci"}
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = d.json() })
	wantCode(t, v, "the box's tailnet in capitals", tailReq(aliceV4, nil), 200)
	// The box's device in another tailnet than it was: nobody of it.
	f.set(func(f *fakeLocalAPI) { f.status = selfStatus("Running", "other.ts.net") })
	v.setTailnet(f.client())
	wantCode(t, v, "after the box's device moved", tailReq(aliceV4, nil), 403)
}

// A tagged device is a server's, not a person's: let in only by an entry
// that names one of its tags. A person's device is let in by an entry that
// names none, and never by one that names tags: tags let in those tagged
// devices alone.
func TestTaggedDeviceNeedsAListedTag(t *testing.T) {
	f := newFakeLocalAPI(t)
	v, _, _ := newTailnetVerifier(t, tailnetTable(), f)
	tagged := alice()
	tagged.tags = []string{"tag:ci", "tag:build"}
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = tagged.json() })
	wantCode(t, v, "tagged, the entry names none", tailReq(aliceV4, nil), 403)
	for _, tc := range []struct {
		tags []string
		want int
	}{{[]string{"tag:build"}, 200}, {[]string{"tag:other", "tag:ci"}, 200}, {[]string{"tag:Ci"}, 403}, {[]string{"tag:other"}, 403}} {
		tab := tailnetTable()
		tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, TailnetTags: tc.tags}}
		v.Update(tab, vKey)
		wantCode(t, v, fmt.Sprintf("tagged, the entry names %v", tc.tags), tailReq(aliceV4, nil), tc.want)
	}
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = alice().json() })
	wantCode(t, v, "a person's device, the entry names tags", tailReq(aliceV4, nil), 403)
	tab := tailnetTable()
	tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, TailnetTags: []string{"tag:ci"}}, {Tailnet: true}}
	v.Update(tab, vKey)
	wantCode(t, v, "a person's device, beside an entry of tags one without", tailReq(aliceV4, nil), 200)
	// Tags the verifier can't read make the entry admit nobody.
	for _, bad := range [][]string{{"ci"}, {"tag:"}, {"tag:a b"}, {""}} {
		tab := tailnetTable()
		tab.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, TailnetTags: bad}}
		v.Update(tab, vKey)
		wantCode(t, v, fmt.Sprintf("tags %q", bad), tailReq(aliceV4, nil), 403)
	}
	tab = tailnetTable()
	tab.Routes[routeT] = []model.VerifyEntry{{TailnetTags: []string{"tag:ci"}}}
	v.Update(tab, vKey)
	wantCode(t, v, "tags without tailnet", tailReq(aliceV4, nil), 403)
}

// Whatever goes wrong asking refuses: a WhoIs that never answers (the
// check's deadline, on the verifier's clock), an error status, an answer
// that can't be read or is too large, no socket, a device not running, a
// status that can't be read.
func TestWhoIsFailureRefuses(t *testing.T) {
	f := newFakeLocalAPI(t)
	v, _, clk := newTailnetVerifier(t, tailnetTable(), f)
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = alice().json() })
	wantCode(t, v, "alice", tailReq(aliceV4, nil), 200)

	t.Run("a WhoIs that never answers", func(t *testing.T) {
		asked := make(chan string, 4)
		f.set(func(f *fakeLocalAPI) { f.hang, f.asked = true, asked })
		defer f.set(func(f *fakeLocalAPI) { f.hang, f.asked = false, nil })
		got := make(chan int, 1)
		mark := clk.Mark()
		go func() { got <- code(v, tailReq(aliceV4, nil)) }()
		<-asked
		clk.BlockUntilNew(mark, 1)
		clk.Advance(verifyDeadline)
		if c := <-got; c != 403 {
			t.Errorf("%d, want 403", c)
		}
	})
	for what, set := range map[string]func(f *fakeLocalAPI){
		"an error status": func(f *fakeLocalAPI) { f.code = http.StatusInternalServerError },
		"a redirect":      func(f *fakeLocalAPI) { f.code = http.StatusFound },
		"forbidden":       func(f *fakeLocalAPI) { f.code = http.StatusForbidden },
		"not JSON":        func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = "<html>alice</html>" },
		"no node":         func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = `{"UserProfile":{"ID":1}}` },
		"too large": func(f *fakeLocalAPI) {
			f.whois[aliceV4.String()] = alice().json() + strings.Repeat(" ", tailnetMaxBody)
		},
		"not running":           func(f *fakeLocalAPI) { f.status = selfStatus("NeedsLogin", tailSuffix) },
		"status not JSON":       func(f *fakeLocalAPI) { f.status = "Running" },
		"status with no suffix": func(f *fakeLocalAPI) { f.status = selfStatus("Running", "") },
		"status with no id of its own": func(f *fakeLocalAPI) {
			f.status = strings.Replace(selfStatus("Running", tailSuffix), `"ID":"nSELF"`, `"ID":""`, 1)
		},
		"status with no device of its own": func(f *fakeLocalAPI) {
			f.status = `{"BackendState":"Running","CurrentTailnet":{"MagicDNSSuffix":"` + tailSuffix + `"}}`
		},
	} {
		t.Run(what, func(t *testing.T) {
			f.set(func(f *fakeLocalAPI) {
				f.code, f.whois[aliceV4.String()], f.status = 0, alice().json(), selfStatus("Running", tailSuffix)
				set(f)
			})
			v.setTailnet(f.client()) // Self read again
			wantCode(t, v, what, tailReq(aliceV4, nil), 403)
		})
	}
	t.Run("no socket", func(t *testing.T) {
		v.setTailnet(newTailnetClient(f.dataRoot, filepath.Join(filepath.Dir(f.dir), "elsewhere")))
		wantCode(t, v, "no socket", tailReq(aliceV4, nil), 403)
	})
	t.Run("no tailnet", func(t *testing.T) {
		v.setTailnet(nil)
		wantCode(t, v, "no tailnet", tailReq(aliceV4, nil), 403)
	})
}

// A tailnet entry holds only for a check from the tailnet edge, whose
// device is the one Sg-Peer names (and Sg-Client too): from sg-caddy's
// address, or sg-caddypublic's, it never does, and WhoIs is not asked.
func TestSgPeerOnlyFromCaddyTailnet(t *testing.T) {
	f := newFakeLocalAPI(t)
	f.set(func(f *fakeLocalAPI) {
		f.whois[aliceV4.String()] = alice().json()
		f.whois[aliceV6.String()] = alice().json()
	})
	v, p, _ := newTailnetVerifier(t, tailnetTable(), f)
	wantCode(t, v, "alice from the tailnet edge", tailReq(aliceV4, nil), 200)
	wantCode(t, v, "alice's IPv6 from the tailnet edge", tailReq(aliceV6, nil), 200)
	n := f.whoisCalls()
	for _, from := range []netip.Addr{caddyIP, publicIP} {
		r := tailReq(aliceV4, nil)
		r.RemoteAddr = netip.AddrPortFrom(from, 40000).String()
		wantCode(t, v, "from "+from.String(), r, 403)
	}
	for what, h := range map[string]map[string]string{
		"no Sg-Peer":                 {"Sg-Peer": absent},
		"Sg-Peer not an address":     {"Sg-Peer": "alice"},
		"Sg-Peer with a port":        {"Sg-Peer": "100.64.0.2:4000"},
		"Sg-Peer with a zone":        {"Sg-Peer": "fd7a:115c:a1e0::2%eth0", "Sg-Client": "fd7a:115c:a1e0::2%eth0"},
		"Sg-Peer mapped":             {"Sg-Peer": "::ffff:100.64.0.2", "Sg-Client": "::ffff:100.64.0.2"},
		"Sg-Peer outside the ranges": {"Sg-Peer": "198.51.100.7", "Sg-Client": "198.51.100.7"},
		"Sg-Peer not Sg-Client":      {"Sg-Client": "100.64.0.3"},
		"Sg-Via other":               {"Sg-Via": "other"},
	} {
		wantCode(t, v, what, tailReq(aliceV4, h), 403)
	}
	two := tailReq(aliceV4, nil)
	two.Header.Add("Sg-Peer", aliceV4.String())
	wantCode(t, v, "two Sg-Peer", two, 403)
	if got := f.whoisCalls(); got != n {
		t.Errorf("WhoIs was asked %d times for checks that can't hold", got-n)
	}
	// sg-tailnet's address no longer a peer's: nothing from there.
	tab := tailnetTable()
	tab.Peers = []string{"sg-caddy", "sg-caddypublic"}
	v.Update(tab, vKey)
	wantCode(t, v, "sg-tailnet not in the table's peers", tailReq(aliceV4, nil), 403)
	v.Update(tailnetTable(), vKey)
	p.set(ingress.TailnetName, netip.MustParseAddr("10.9.0.7"))
	v.refresh(context.Background())
	wantCode(t, v, "sg-tailnet at another address", tailReq(aliceV4, nil), 403)
}

// An entry with tailnet and a token asks WhoIs once, and only once its
// token holds; so does a route of two tailnet entries, and a check during
// an apply that both tables decide.
func TestTailnetAndTokenOneCall(t *testing.T) {
	f := newFakeLocalAPI(t)
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = alice().json() })
	tab := tailnetTable()
	tab.Routes[routeT] = []model.VerifyEntry{
		{Tailnet: true, TailnetTags: []string{"tag:x"}, Header: "X-Gate", MAC: mac(vKey, routeT, "X-Gate", tokT)},
		{Tailnet: true, Prefixes: []string{"100.64.0.0/24"}, Header: "X-Gate", MAC: mac(vKey, routeT, "X-Gate", tokT)},
	}
	v, _, _ := newTailnetVerifier(t, tab, f)
	if _, ok := v.tailnet.Load().selfFor(context.Background()); !ok {
		t.Fatal("Self")
	}
	calls := func(what string, r *http.Request, want, whois int) {
		t.Helper()
		n := f.whoisCalls()
		wantCode(t, v, what, r, want)
		if got := f.whoisCalls() - n; got != whois {
			t.Errorf("%s: WhoIs asked %d times, want %d", what, got, whois)
		}
	}
	calls("no token", tailReq(aliceV4, nil), 403, 0)
	calls("a wrong token", tailReq(aliceV4, map[string]string{"Sg-Token-X-Gate": "nope-0123456789"}), 403, 0)
	calls("the token", tailReq(aliceV4, map[string]string{"Sg-Token-X-Gate": tokT}), 200, 1)
	f.set(func(f *fakeLocalAPI) {
		f.whois[aliceV4.String()] = func() device { d := alice(); d.tags = []string{"tag:y"}; return d }().json()
	})
	calls("the token, a tag neither names", tailReq(aliceV4, map[string]string{"Sg-Token-X-Gate": tokT}), 403, 1)
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = alice().json() })

	// During an apply both tables decide, by one WhoIs.
	next := tailnetTable()
	next.Routes[routeT] = []model.VerifyEntry{{Tailnet: true, Header: "X-Gate", MAC: mac(vKey, routeT, "X-Gate", tokT)}}
	v.updateDuring(next, vKey, tab, vKey)
	calls("during an apply", tailReq(aliceV4, map[string]string{"Sg-Token-X-Gate": tokT}), 200, 1)
}

// Nothing tailscaled answers leaves the agent: not in the report, whose
// tailnet facts are addresses of the tailnet's ranges and one word of
// tailnetStates, and not in the log.
func TestTailnetTextNeverLeaves(t *testing.T) {
	const mark = "MARK-3c1d"
	f := newFakeLocalAPI(t)
	hostile := device{id: mark, name: "x." + mark + ".", addrs: []netip.Addr{aliceV4}}
	f.set(func(f *fakeLocalAPI) {
		f.whois[aliceV4.String()] = hostile.json()
		f.whois["100.64.0.3"] = mark + "<html>"
		b, _ := json.Marshal(map[string]any{"BackendState": mark, "TailscaleIPs": []string{mark, "10.0.0.1", "8.8.8.8"},
			"Self": map[string]any{"ID": mark, "TailscaleIPs": []string{mark}}, "CurrentTailnet": map[string]any{"MagicDNSSuffix": mark}, "Health": []string{mark}})
		f.status = string(b)
	})

	dir := t.TempDir()
	k := nodeKey(t, dir)
	as := verifyAsgWith(t, 1, k, vKey, tailnetTable())
	as.Containers = append(as.Containers, model.Container{Name: ingress.TailnetName, Image: "img@sha256:1"})
	rel, err := filepath.Rel(filepath.Join(f.dataRoot, "volumes"), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	as.Volumes = append(as.Volumes, model.VolumeSpec{Name: ingress.TailnetRunVolume, Path: filepath.ToSlash(rel)})
	p := newPeers()
	p.set(ingress.TailnetName, tailnetIP)
	rt := &peerRuntime{peers: p}
	fs := newFakeServer(t, as)
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.DataRoot = f.dataRoot
	a.verifyClock = clock.NewFake(vStart)
	var logs lockedBuffer
	a.Logf = func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) }
	runFor(t, a, func() bool {
		for _, r := range fs.rawReports() {
			if strings.Contains(r, `"tailnet"`) {
				return true
			}
		}
		return false
	})
	v := a.theVerifier()
	v.refresh(context.Background())
	v.setEdge(testEdge)
	wantCode(t, v, "a hostile WhoIs", tailReq(aliceV4, nil), 403)
	wantCode(t, v, "an answer of no JSON", tailReq(netip.MustParseAddr("100.64.0.3"), nil), 403)
	f.set(func(f *fakeLocalAPI) { f.code = 500 })
	v.setTailnet(f.client())
	wantCode(t, v, "an error", tailReq(aliceV4, nil), 403)

	var facts *struct {
		IPv4, IPv6, State string
	}
	for _, r := range fs.rawReports() {
		if strings.Contains(r, mark) {
			t.Errorf("a report carries tailscaled's text: %s", r)
		}
		var rep struct {
			Tailnet *struct{ IPv4, IPv6, State string } `json:"tailnet"`
		}
		json.Unmarshal([]byte(r), &rep)
		if rep.Tailnet != nil {
			facts = (*struct{ IPv4, IPv6, State string })(rep.Tailnet)
		}
	}
	if facts == nil || facts.State != "unknown" || facts.IPv4 != "" || facts.IPv6 != "" {
		t.Errorf("the report's tailnet facts: %+v, want the state unknown and no address", facts)
	}
	if strings.Contains(logs.String(), mark) {
		t.Errorf("the log carries tailscaled's text: %s", logs.String())
	}
}

// The report's tailnet facts are the box's device's addresses and state;
// a node without sg-tailnet reports none.
func TestReportTellsTheTailnet(t *testing.T) {
	f := newFakeLocalAPI(t)
	dir := t.TempDir()
	k := nodeKey(t, dir)
	as := verifyAsgWith(t, 1, k, vKey, tailnetTable())
	as.Containers = append(as.Containers, model.Container{Name: ingress.TailnetName, Image: "img@sha256:1"})
	rel, _ := filepath.Rel(filepath.Join(f.dataRoot, "volumes"), f.dir)
	as.Volumes = append(as.Volumes, model.VolumeSpec{Name: ingress.TailnetRunVolume, Path: filepath.ToSlash(rel)})
	plain := asg(1, "sg-caddy")
	fs := newFakeServer(t, as)
	a := newTestAgent(t, fs.srv.URL, dir, &peerRuntime{peers: newPeers()})
	a.DataRoot = f.dataRoot
	a.verifyClock = clock.NewFake(vStart)
	var got []string
	runFor(t, a, func() bool {
		got = nil
		for _, r := range fs.rawReports() {
			var rep struct {
				Tailnet *struct{ IPv4, IPv6, State string } `json:"tailnet"`
			}
			json.Unmarshal([]byte(r), &rep)
			if rep.Tailnet != nil {
				got = []string{rep.Tailnet.IPv4, rep.Tailnet.IPv6, rep.Tailnet.State}
			}
		}
		return got != nil
	})
	if want := []string{selfV4.String(), selfV6.String(), "running"}; !slices.Equal(got, want) {
		t.Errorf("the facts: %v, want %v", got, want)
	}
	// Each word, and one it does not know.
	for state, want := range map[string]string{"Running": "running", "NeedsLogin": "needs-login", "NeedsMachineAuth": "needs-machine-auth",
		"Stopped": "stopped", "Starting": "starting", "NoState": "unknown", "": "unknown", "running": "unknown"} {
		f.set(func(f *fakeLocalAPI) { f.status = selfStatus(state, tailSuffix) })
		s, err := f.client().Self(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if s.State != want {
			t.Errorf("%q: %q, want %q", state, s.State, want)
		}
	}

	fs2 := newFakeServer(t, plain)
	a2 := newTestAgent(t, fs2.srv.URL, t.TempDir(), &peerRuntime{peers: newPeers()})
	a2.DataRoot = f.dataRoot
	runFor(t, a2, func() bool { return fs2.reportCount() > 1 })
	for _, r := range fs2.rawReports() {
		if strings.Contains(r, `"tailnet"`) {
			t.Errorf("a node without sg-tailnet reports tailnet facts: %s", r)
		}
	}
}

// A tailscaled that doesn't answer holds at most tailnetMaxAsksPerRoute
// of a route's checks, and tailnetMaxAsks of the box's, in flight: one
// route (an organisation's) can't use up the other routes' share, and the
// next check past either bound is answered 429 at once, without asking,
// with a sentence of its own in the log, while a token check of the public
// edge is answered meanwhile.
func TestTailnetAsksAreBounded(t *testing.T) {
	f := newFakeLocalAPI(t)
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = alice().json() })
	tab := tailnetTable()
	routes := []string{routeT}
	for i := 1; len(routes)*tailnetMaxAsksPerRoute <= tailnetMaxAsks; i++ {
		r := fmt.Sprintf("t%d.example.net", i)
		tab.Routes[r] = []model.VerifyEntry{{Tailnet: true}}
		routes = append(routes, r)
	}
	v, _, clk := newTailnetVerifier(t, tab, f)
	var mu sync.Mutex
	var logs strings.Builder
	v.logf = func(f string, args ...any) { mu.Lock(); fmt.Fprintf(&logs, f+"\n", args...); mu.Unlock() }
	on := func(route string) *http.Request { return tailReq(aliceV4, map[string]string{"Sg-Route": route}) }
	wantCode(t, v, "alice", tailReq(aliceV4, nil), 200)
	asked := make(chan string, tailnetMaxAsks+1)
	f.set(func(f *fakeLocalAPI) { f.hang, f.asked = true, asked })
	defer f.set(func(f *fakeLocalAPI) { f.hang, f.asked = false, nil })
	mark := clk.Mark()
	got := make(chan int, tailnetMaxAsks)
	held := 0
	hold := func(route string, n int) {
		for range n {
			go func() { got <- code(v, on(route)) }()
		}
		for range n {
			<-asked
		}
		held += n
	}
	// past checks one more check past a bound: answered at once, and never
	// asked of tailscaled.
	past := func(what, route string) {
		t.Helper()
		res := make(chan int, 1)
		go func() { res <- code(v, on(route)) }()
		select {
		case c := <-res:
			if c != 429 {
				t.Errorf("%s: %d, want 429", what, c)
			}
		case <-asked:
			t.Fatalf("%s: asked tailscaled", what)
		}
	}
	hold(routeT, tailnetMaxAsksPerRoute)
	past("one more of the route", routeT)
	for _, r := range routes[1:] {
		if held+tailnetMaxAsksPerRoute > tailnetMaxAsks {
			hold(r, tailnetMaxAsks-held)
			break
		}
		hold(r, tailnetMaxAsksPerRoute) // another route still asks
	}
	past("one more of the box", routes[len(routes)-1])
	wantCode(t, v, "a token of the public edge", req(caddyIP, map[string]string{"Sg-Token-Authorization": "Bearer " + tokA}), 200)
	clk.BlockUntilNew(mark, tailnetMaxAsks)
	clk.Advance(verifyDeadline)
	for range held {
		if c := <-got; c != 403 {
			t.Errorf("a check that waited for tailscaled: %d", c)
		}
	}
	f.set(func(f *fakeLocalAPI) { f.hang = false })
	wantCode(t, v, "alice, once it answers", tailReq(aliceV4, nil), 200)
	mu.Lock()
	out := logs.String()
	mu.Unlock()
	if !strings.Contains(out, "too many tailnet checks at once") {
		t.Errorf("the log does not say the bound was reached:\n%s", out)
	}
	if strings.Count(out, "too many tailnet checks") != 1 {
		t.Errorf("the bound is said more than once:\n%s", out)
	}
}

// One organisation's routes ask tailscaled at most tailnetMaxAsksPerOrg at
// once, however many routes it has: another organisation's check is still
// asked while they hang.
func TestTailnetAsksBoundedPerOrganisation(t *testing.T) {
	f := newFakeLocalAPI(t)
	f.set(func(f *fakeLocalAPI) { f.whois[aliceV4.String()] = alice().json() })
	tab := tailnetTable()
	tab.Orgs = map[string]string{routeT: "a"}
	var ours []string
	for i := 1; len(ours)*tailnetMaxAsksPerRoute < tailnetMaxAsks; i++ {
		r := fmt.Sprintf("a%d.example.net", i)
		tab.Routes[r] = []model.VerifyEntry{{Tailnet: true}}
		tab.Orgs[r] = "a"
		ours = append(ours, r)
	}
	tab.Routes["b.example.net"] = []model.VerifyEntry{{Tailnet: true}}
	tab.Orgs["b.example.net"] = "b"
	v, _, clk := newTailnetVerifier(t, tab, f)
	on := func(route string) *http.Request { return tailReq(aliceV4, map[string]string{"Sg-Route": route}) }
	wantCode(t, v, "alice", tailReq(aliceV4, nil), 200) // Self is read
	asked := make(chan string, tailnetMaxAsks+1)
	f.set(func(f *fakeLocalAPI) { f.hang, f.asked = true, asked })
	defer f.set(func(f *fakeLocalAPI) { f.hang, f.asked = false, nil })
	mark := clk.Mark()
	got := make(chan int, tailnetMaxAsks)
	held := 0
	for _, r := range ours {
		if held == tailnetMaxAsksPerOrg {
			break
		}
		for range min(tailnetMaxAsksPerRoute, tailnetMaxAsksPerOrg-held) {
			go func() { got <- code(v, on(r)) }()
			<-asked
			held++
		}
	}
	// Organisation a holds its bound: one more of it, on a route that asks
	// nothing yet, is answered at once.
	res := make(chan int, 1)
	go func() { res <- code(v, on(ours[len(ours)-1])) }()
	select {
	case c := <-res:
		if c != 429 {
			t.Errorf("one more of organisation a: %d, want 429", c)
		}
	case <-asked:
		t.Fatal("one more of organisation a asked tailscaled")
	}
	// Organisation b's check is asked.
	go func() { got <- code(v, on("b.example.net")) }()
	<-asked
	held++
	clk.BlockUntilNew(mark, held)
	clk.Advance(verifyDeadline)
	for range held {
		<-got
	}
}

// Self names the control server the device is on, by its hash
// (ingress.TailnetServer of tailscaled's ControlURL), and none when the
// prefs can't be read or name none; the rest is read all the same.
func TestSelfNamesTheControlServer(t *testing.T) {
	f := newFakeLocalAPI(t)
	ctx := context.Background()
	self, err := f.client().Self(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if self.Server != ingress.TailnetServer("https://hs.example.net") || self.State != "running" {
		t.Errorf("self %+v, want the server %s", self, ingress.TailnetServer("https://hs.example.net"))
	}
	// An empty ControlURL is tailscaled's default server.
	f.set(func(f *fakeLocalAPI) { f.prefs = `{"ControlURL":""}` })
	if self, err := f.client().Self(ctx); err != nil || self.Server != ingress.TailnetServer("") {
		t.Errorf("no ControlURL: self %+v, %v", self, err)
	}
	for _, prefs := range []string{"", "not json", `{"ControlURL":5}`, `[]`} {
		f.set(func(f *fakeLocalAPI) { f.prefs = prefs })
		self, err := f.client().Self(ctx)
		if err != nil || self.Server != "" || self.State != "running" {
			t.Errorf("prefs %q: self %+v, %v", prefs, self, err)
		}
	}
}

// A tailscaled that never answers costs the report a check's wait
// (verifyDeadline, on the verifier's clock) once: the reports after say
// not-answering without asking, for tailnetStuckFor, and then ask again.
// One that answers again is reported as ever.
func TestReportBoundsAStuckTailscaled(t *testing.T) {
	f := newFakeLocalAPI(t)
	v, _, clk := newTailnetVerifier(t, tailnetTable(), f)
	asked := make(chan string, 8)
	f.set(func(f *fakeLocalAPI) { f.hang, f.asked = true, asked })
	ctx := context.Background()
	got := make(chan *api.TailnetFacts, 1)
	mark := clk.Mark()
	go func() { got <- v.tailnetFacts(ctx) }()
	<-asked
	clk.BlockUntilNew(mark, 1)
	clk.Advance(verifyDeadline)
	if r := <-got; r == nil || r.State != tailnetNotAnswering {
		t.Fatalf("a stuck read: %+v", r)
	}
	for i := 0; i < 3; i++ {
		if r := v.tailnetFacts(ctx); r == nil || r.State != tailnetNotAnswering {
			t.Fatalf("the report after: %+v", r)
		}
	}
	if len(asked) != 0 {
		t.Errorf("asked again within tailnetStuckFor: %d", len(asked))
	}
	f.set(func(f *fakeLocalAPI) { f.hang, f.asked = false, nil })
	clk.Advance(tailnetStuckFor)
	if r := v.tailnetFacts(ctx); r == nil || r.State != "running" {
		t.Errorf("once it answers: %+v", r)
	}
}

// stateAsker answers Self with the state it holds, counting the asks.
type stateAsker struct {
	mu    sync.Mutex
	state string
	asks  int
}

func (a *stateAsker) WhoIs(context.Context, netip.Addr) (tailnetPeer, error) {
	return tailnetPeer{}, errTailnetNoPeer
}

func (a *stateAsker) Self(context.Context) (tailnetSelf, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asks++
	return tailnetSelf{State: a.state, Tailnet: "tail.example", ID: "self"}, nil
}

// A device read while tailscaled starts (a new tailnet image, a restart) is
// kept for tailnetRetryAfter, not tailnetSelfFor: the routes on the tailnet
// answer once it runs, not up to 30 seconds after.
func TestSelfNotRunningIsReadAgainSoon(t *testing.T) {
	clk := clock.NewFake(vStart)
	a := &stateAsker{state: "starting"}
	src := &tailnetSource{ask: a, clk: clk}
	ctx := context.Background()
	if s, ok := src.selfFor(ctx); !ok || s.State != "starting" {
		t.Fatalf("the first read: %+v, %v", s, ok)
	}
	a.mu.Lock()
	a.state = "running"
	a.mu.Unlock()
	clk.Advance(tailnetRetryAfter)
	if s, ok := src.selfFor(ctx); !ok || s.State != "running" {
		t.Errorf("%s after a starting device: %+v, %v; want it read again", tailnetRetryAfter, s, ok)
	}
	// A running one is kept.
	clk.Advance(tailnetSelfFor / 2)
	src.selfFor(ctx)
	if a.asks != 2 {
		t.Errorf("a running device was asked %d times, want 2", a.asks)
	}
}
