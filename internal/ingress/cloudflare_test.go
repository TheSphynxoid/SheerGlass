package ingress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

const (
	apiToken  = "cf-api-t0ken-value"
	tunToken  = "tunnel-t0ken-value"
	accountID = "acc1"
	zoneID    = "zone1"
)

type fakeRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment"`
}

// fakeCF is a minimal Cloudflare v4 API: tunnels, their configuration and
// DNS records of one zone. It records every write.
type fakeCF struct {
	mu      sync.Mutex
	t       *testing.T
	records []fakeRecord
	tunnels map[string]string // id -> name
	ingress map[string]any    // tunnel id -> config
	writes  []string          // "METHOD path"
	fail    bool
	zones   []map[string]any // GET /zones, served per_page at a time
	zonesAt []string         // "page/per_page" of each GET /zones
	// verifyStatus, when set, is returned by /user/tokens/verify; zonesStatus
	// by GET /zones.
	verifyStatus, zonesStatus int
	// accountToken: the token is account-owned, so /user/tokens/verify
	// refuses it and /accounts/<id>/tokens/verify accepts it.
	accountToken bool
	verified     []string // the verify paths called
}

func newFakeCF(t *testing.T) (*fakeCF, *httptest.Server) {
	f := &fakeCF{t: t, tunnels: map[string]string{}, ingress: map[string]any{}}
	hs := httptest.NewServer(f)
	t.Cleanup(hs.Close)
	return f, hs
}

func (f *fakeCF) reply(w http.ResponseWriter, result any) {
	json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+apiToken {
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": "Authentication error"}}})
		return
	}
	if f.fail {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 1, "message": "boom"}}})
		return
	}
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
	}
	var body map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		if err := json.Unmarshal(b, &body); err != nil {
			f.t.Errorf("bad body: %v", err)
		}
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify") {
		f.verified = append(f.verified, r.URL.Path)
		user := r.URL.Path == "/user/tokens/verify"
		if !user && (!f.accountToken || r.URL.Path != "/accounts/"+accountID+"/tokens/verify") {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 7003, "message": "No route"}}})
			return
		}
		if user && f.accountToken {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 1000, "message": "Invalid API Token"}}})
			return
		}
		if f.verifyStatus != 0 {
			w.WriteHeader(f.verifyStatus)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 1000, "message": "Invalid API Token"}}})
			return
		}
		f.reply(w, map[string]any{"id": "tok1", "status": "active"})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/zones" {
		if f.zonesStatus != 0 {
			w.WriteHeader(f.zonesStatus)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 9109, "message": "Unauthorized to access requested resource"}}})
			return
		}
		q := r.URL.Query()
		page, _ := strconv.Atoi(q.Get("page"))
		per, _ := strconv.Atoi(q.Get("per_page"))
		if page < 1 {
			page = 1
		}
		f.zonesAt = append(f.zonesAt, fmt.Sprintf("%d/%d", page, per))
		lo, hi := min((page-1)*per, len(f.zones)), min(page*per, len(f.zones))
		json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": f.zones[lo:hi],
			"result_info": map[string]any{"page": page, "per_page": per, "total_pages": (len(f.zones) + per - 1) / per}})
		return
	}
	tunnels := "/accounts/" + accountID + "/cfd_tunnel"
	records := "/zones/" + zoneID + "/dns_records"
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == tunnels:
		out := []any{}
		for id, name := range f.tunnels {
			if name == r.URL.Query().Get("name") && r.URL.Query().Get("is_deleted") == "false" {
				out = append(out, map[string]any{"id": id, "name": name})
			}
		}
		f.reply(w, out)
	case r.Method == http.MethodPost && p == tunnels:
		if body["config_src"] != "cloudflare" {
			f.t.Errorf("tunnel create config_src = %v", body["config_src"])
		}
		id := fmt.Sprintf("tun-%d", len(f.tunnels)+1)
		f.tunnels[id] = body["name"].(string)
		f.reply(w, map[string]any{"id": id, "name": body["name"], "token": tunToken})
	case r.Method == http.MethodGet && strings.HasSuffix(p, "/token"):
		f.reply(w, tunToken)
	case strings.HasSuffix(p, "/configurations"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, tunnels+"/"), "/configurations")
		if r.Method == http.MethodPut {
			f.ingress[id] = body["config"]
		}
		f.reply(w, map[string]any{"tunnel_id": id, "config": f.ingress[id]})
	case r.Method == http.MethodGet && p == records:
		out := []fakeRecord{}
		for _, rec := range f.records {
			if n := r.URL.Query().Get("name"); n == "" || rec.Name == n {
				out = append(out, rec)
			}
		}
		f.reply(w, out)
	case r.Method == http.MethodPost && p == records:
		rec := fakeRecord{ID: fmt.Sprintf("rec-%d", len(f.records)+1)}
		remarshal(body, &rec)
		f.records = append(f.records, rec)
		f.reply(w, rec)
	case r.Method == http.MethodGet && strings.HasPrefix(p, records+"/"):
		id := strings.TrimPrefix(p, records+"/")
		for _, rec := range f.records {
			if rec.ID == id {
				f.reply(w, rec)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": 81044, "message": "Record does not exist"}}})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, records+"/"):
		id := strings.TrimPrefix(p, records+"/")
		for i := range f.records {
			if f.records[i].ID == id {
				f.records = append(f.records[:i], f.records[i+1:]...)
				f.reply(w, map[string]any{"id": id})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPut && strings.HasPrefix(p, records+"/"):
		id := strings.TrimPrefix(p, records+"/")
		for i := range f.records {
			if f.records[i].ID == id {
				remarshal(body, &f.records[i])
				f.records[i].ID = id
				f.reply(w, f.records[i])
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		f.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

func remarshal(in any, out any) {
	b, _ := json.Marshal(in)
	json.Unmarshal(b, out)
}

type cfEnv struct {
	st    *store.Store
	f     *fakeCF
	cf    *CloudflareAPI
	log   *audit.Log
	token string // what the token source returns
}

func newCFEnv(t *testing.T) *cfEnv {
	t.Helper()
	f, hs := newFakeCF(t)
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	e := &cfEnv{st: st, f: f, log: log, token: apiToken}
	e.cf = NewCloudflare(accountID, func(context.Context) (string, error) { return e.token, nil }, log, "default")
	e.cf.BaseURL = hs.URL
	return e
}

func (e *cfEnv) audit(t *testing.T, action string) []audit.Entry {
	t.Helper()
	es, err := e.log.List(context.Background(), e.st.For(store.NewScope("default", store.AppSet{All: true})), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range es {
		b, _ := json.Marshal(en.Data)
		if strings.Contains(string(b)+en.Target, apiToken) || strings.Contains(string(b)+en.Target, tunToken) {
			t.Errorf("token in audit entry %+v", en)
		}
		if en.Actor != "sheerglass" {
			t.Errorf("audit actor = %q", en.Actor)
		}
	}
	return es
}

func TestCloudflareRefusesUntaggedRecord(t *testing.T) {
	e := newCFEnv(t)
	// Set up by hand for another app (not SheerGlass's): no comment.
	e.f.records = []fakeRecord{{ID: "p1", Type: "CNAME", Name: "other.example.test", Content: "other.cfargotunnel.com", Proxied: true}}
	err := e.cf.EnsureCNAME(context.Background(), zoneID, "other.example.test", "tun-1.cfargotunnel.com")
	if !errors.Is(err, ErrNotOurs) {
		t.Fatalf("err = %v, want ErrNotOurs", err)
	}
	if len(e.f.writes) != 0 {
		t.Errorf("writes sent for a record SheerGlass does not own: %v", e.f.writes)
	}
	if e.f.records[0].Content != "other.cfargotunnel.com" {
		t.Errorf("record changed: %+v", e.f.records[0])
	}
	// A record with a different comment (or of another type) is not ours either.
	e.f.records = []fakeRecord{{ID: "p2", Type: "A", Name: "x.example.test", Content: "192.0.2.1", Comment: "managed-by: someone"}}
	if err := e.cf.EnsureCNAME(context.Background(), zoneID, "x.example.test", "t"); !errors.Is(err, ErrNotOurs) {
		t.Errorf("err = %v, want ErrNotOurs", err)
	}
	if len(e.f.writes) != 0 || len(e.audit(t, "dns.change")) != 0 {
		t.Errorf("writes %v or audit entries for refused records", e.f.writes)
	}
}

func TestCloudflareCreatesAndUpdatesTaggedCNAME(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	if err := e.cf.EnsureCNAME(ctx, zoneID, "app.example.test", "tun-1.cfargotunnel.com"); err != nil {
		t.Fatal(err)
	}
	want := fakeRecord{ID: "rec-1", Type: "CNAME", Name: "app.example.test", Content: "tun-1.cfargotunnel.com", Proxied: true, Comment: ManagedComment}
	if len(e.f.records) != 1 || e.f.records[0] != want {
		t.Fatalf("records = %+v, want %+v", e.f.records, want)
	}
	// Unchanged: no write, no audit.
	if err := e.cf.EnsureCNAME(ctx, zoneID, "app.example.test", "tun-1.cfargotunnel.com"); err != nil {
		t.Fatal(err)
	}
	if len(e.f.writes) != 1 {
		t.Errorf("writes = %v, want only the create", e.f.writes)
	}
	// Ours with another target: updated.
	if err := e.cf.EnsureCNAME(ctx, zoneID, "app.example.test", "tun-2.cfargotunnel.com"); err != nil {
		t.Fatal(err)
	}
	if e.f.records[0].Content != "tun-2.cfargotunnel.com" || e.f.records[0].Comment != ManagedComment {
		t.Errorf("record = %+v", e.f.records[0])
	}
	es := e.audit(t, "dns.change")
	if len(es) != 2 {
		t.Fatalf("dns.change entries = %d, want 2 (create, update)", len(es))
	}
	var actions []string
	for _, en := range es {
		actions = append(actions, fmt.Sprint(en.Data["action"]))
		if en.Data["host"] != "app.example.test" {
			t.Errorf("audit data = %v", en.Data)
		}
	}
	if j := strings.Join(actions, ","); !strings.Contains(j, "create") || !strings.Contains(j, "update") {
		t.Errorf("actions = %v", actions)
	}
}

func TestCloudflareTunnel(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	id, tok, err := e.cf.EnsureTunnel(ctx, "sheerglass-box")
	if err != nil {
		t.Fatal(err)
	}
	if id == "" || tok != tunToken {
		t.Fatalf("EnsureTunnel = %q (token ok=%v)", id, tok == tunToken)
	}
	id2, tok2, err := e.cf.EnsureTunnel(ctx, "sheerglass-box")
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id || tok2 != tunToken || len(e.f.tunnels) != 1 {
		t.Errorf("second EnsureTunnel made another tunnel or lost the token: %q %v", id2, e.f.tunnels)
	}

	if err := e.cf.PutTunnelIngress(ctx, id, []string{"b.example.test", "a.example.test"}, "http://sg-caddy:80"); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"ingress": []any{
		map[string]any{"hostname": "a.example.test", "service": "http://sg-caddy:80"},
		map[string]any{"hostname": "b.example.test", "service": "http://sg-caddy:80"},
		map[string]any{"service": "http_status:404"},
	}}
	if !jsonEq(e.f.ingress[id], want) {
		t.Errorf("tunnel config = %v, want %v", e.f.ingress[id], want)
	}
	n := len(e.f.writes)
	if err := e.cf.PutTunnelIngress(ctx, id, []string{"a.example.test", "b.example.test"}, "http://sg-caddy:80"); err != nil {
		t.Fatal(err)
	}
	if len(e.f.writes) != n {
		t.Errorf("unchanged ingress was written again: %v", e.f.writes[n:])
	}
	if es := e.audit(t, "tunnel.change"); len(es) != 2 {
		t.Errorf("tunnel.change entries = %d, want 2 (create, ingress)", len(es))
	}
}

func TestCloudflareErrorsNeverCarryTheToken(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	e.f.fail = true
	_, tok, err := e.cf.EnsureTunnel(ctx, "sheerglass-box")
	if err == nil || tok != "" {
		t.Fatal("EnsureTunnel succeeded against a failing API")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Errorf("error lacks the API's message: %v", err)
	}
	for _, err := range []error{
		err,
		e.cf.EnsureCNAME(ctx, zoneID, "a.example.test", "t"),
		err2(e.cf.ListZones(ctx)),
		err2(e.cf.ManagedRecords(ctx, zoneID)),
		err2(e.cf.HostRecords(ctx, zoneID, "a.example.test")),
		err2(e.cf.TunnelRoutes(ctx, "x")),
		e.cf.DeleteRecord(ctx, zoneID, "rec-1"),
		err2(e.cf.VerifyToken(ctx)),
		e.cf.PutTunnelIngress(ctx, "x", []string{"a.example.test"}, "http://sg-caddy:80"),
	} {
		if err == nil || strings.Contains(err.Error(), apiToken) {
			t.Errorf("err = %v", err)
		}
	}
	// A wrong token: the API refuses; the error does not echo the token.
	e.token = "wrong-t0ken-value"
	e.f.fail = false
	err = e.cf.EnsureCNAME(ctx, zoneID, "a.example.test", "t")
	if err == nil || strings.Contains(err.Error(), "wrong-t0ken-value") {
		t.Errorf("err = %v", err)
	}
	// No token: the call fails before any request, saying so.
	e.token = ""
	if err := e.cf.EnsureCNAME(ctx, zoneID, "a.example.test", "t"); err == nil || !strings.Contains(err.Error(), "api token") {
		t.Errorf("err = %v", err)
	}
	// A token source that fails: its error is wrapped, nothing is sent.
	e.cf.Token = func(context.Context) (string, error) { return "", errors.New("vault locked") }
	if err := e.cf.EnsureCNAME(ctx, zoneID, "a.example.test", "t"); err == nil || !strings.Contains(err.Error(), "vault locked") {
		t.Errorf("err = %v", err)
	}
}

// The token comes from the vault (app _platform, CLOUDFLARE_API_TOKEN) on
// every call: the API sees it as a bearer token, a rotation takes effect on
// the next call, and no error carries it.
func TestCloudflareTokenFromVault(t *testing.T) {
	f, hs := newFakeCF(t)
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log)
	ctx := context.Background()
	if err := vault.Set(ctx, st.For(store.NewScope("default", store.AppSet{All: true})), "_platform", "CLOUDFLARE_API_TOKEN", apiToken, "owner"); err != nil {
		t.Fatal(err)
	}
	cf := NewCloudflare(accountID, func(ctx context.Context) (string, error) {
		return vault.Resolve(ctx, st.For(store.NewScope("default", store.AppSet{All: true})), "_platform", "CLOUDFLARE_API_TOKEN")
	}, log, "default")
	cf.BaseURL = hs.URL
	if err := cf.EnsureCNAME(ctx, zoneID, "a.example.test", "t"); err != nil {
		t.Fatalf("the API refused the vault's token: %v", err)
	}
	if len(f.writes) != 1 {
		t.Fatalf("writes = %v", f.writes)
	}
	// Rotate to a token the API refuses: the next call uses it, and the
	// error does not carry it.
	const wrong = "rotated-wr0ng-token"
	if err := vault.Set(ctx, st.For(store.NewScope("default", store.AppSet{All: true})), "_platform", "CLOUDFLARE_API_TOKEN", wrong, "owner"); err != nil {
		t.Fatal(err)
	}
	err = cf.EnsureCNAME(ctx, zoneID, "b.example.test", "t")
	if err == nil {
		t.Fatal("a refused token succeeded")
	}
	if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), apiToken) {
		t.Error("the error carries a token")
	}
	// No token in the vault: the error says so, without a value.
	if err := NewCloudflare(accountID, func(ctx context.Context) (string, error) {
		return vault.Resolve(ctx, st.For(store.NewScope("other", store.AppSet{All: true})), "_platform", "CLOUDFLARE_API_TOKEN")
	}, log, "other").EnsureCNAME(ctx, zoneID, "c.example.test", "t"); err == nil {
		t.Error("a missing token succeeded")
	}
}

func err2[T any](_ T, err error) error { return err }

func TestListZonesPagesThroughAll(t *testing.T) {
	e := newCFEnv(t)
	var want []Zone
	for i := 0; i < 120; i++ {
		id := fmt.Sprintf("z%03d", i)
		e.f.zones = append(e.f.zones, map[string]any{"id": id, "name": id + ".example.test", "status": "active"})
		want = append(want, Zone{ID: id, Name: id + ".example.test", Status: "active"})
	}
	got, err := e.cf.ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("zones = %d entries, want %d in order", len(got), len(want))
	}
	if !slices.Equal(e.f.zonesAt, []string{"1/50", "2/50", "3/50"}) {
		t.Errorf("requests = %v", e.f.zonesAt)
	}
}

func TestEnsureCNAMEUsesTheGivenZone(t *testing.T) {
	e := newCFEnv(t)
	if err := e.cf.EnsureCNAME(context.Background(), zoneID, "app.example.test", "t"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.f.writes, []string{"POST /zones/" + zoneID + "/dns_records"}) {
		t.Errorf("writes = %v", e.f.writes)
	}
}

func TestDeleteRecordRefusesUntagged(t *testing.T) {
	e := newCFEnv(t)
	e.f.records = []fakeRecord{{ID: "h1", Type: "CNAME", Name: "x.example.test", Content: "o", Comment: "hand-made"}}
	err := e.cf.DeleteRecord(context.Background(), zoneID, "h1")
	if !errors.Is(err, ErrNotOurs) {
		t.Fatalf("err = %v, want ErrNotOurs", err)
	}
	if len(e.f.writes) != 0 || len(e.f.records) != 1 {
		t.Errorf("writes = %v, records = %v", e.f.writes, e.f.records)
	}
}

func TestDeleteRecordAudits(t *testing.T) {
	e := newCFEnv(t)
	e.f.records = []fakeRecord{{ID: "m1", Type: "CNAME", Name: "x.example.test", Content: "o", Comment: ManagedComment}}
	if err := e.cf.DeleteRecord(context.Background(), zoneID, "m1"); err != nil {
		t.Fatal(err)
	}
	if len(e.f.records) != 0 {
		t.Errorf("record not deleted: %v", e.f.records)
	}
	es := e.audit(t, "dns.delete")
	if len(es) != 1 {
		t.Fatalf("dns.delete entries = %d", len(es))
	}
	d := es[0].Data
	if d["host"] != "x.example.test" || d["zone"] != zoneID || d["outcome"] != "done" {
		t.Errorf("audit data = %v", d)
	}
}

func TestVerifyTokenReportsMissingZoneRead(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	e.f.zonesStatus = http.StatusForbidden
	got, err := e.cf.VerifyToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Active || !slices.Contains(got.Missing, "Zone:Read") {
		t.Errorf("check = %+v", got)
	}
	e.f.zonesStatus = 0
	got, err = e.cf.VerifyToken(ctx)
	if err != nil || !got.Active || len(got.Missing) != 0 {
		t.Errorf("check = %+v, %v", got, err)
	}
}

// An account-owned token is refused by /user/tokens/verify; VerifyToken
// then asks the account's own verify endpoint.
func TestVerifyTokenAccountOwned(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	e.f.accountToken = true
	got, err := e.cf.VerifyToken(ctx)
	if err != nil || !got.Active || len(got.Missing) != 0 {
		t.Fatalf("check = %+v, %v", got, err)
	}
	want := []string{"/user/tokens/verify", "/accounts/" + accountID + "/tokens/verify"}
	if !slices.Equal(e.f.verified, want) {
		t.Errorf("verify calls = %q, want %q", e.f.verified, want)
	}
	// A user token never reaches the account endpoint.
	e.f.accountToken, e.f.verified = false, nil
	if _, err := e.cf.VerifyToken(ctx); err != nil || !slices.Equal(e.f.verified, want[:1]) {
		t.Errorf("verify calls = %q, %v", e.f.verified, err)
	}
	// A token neither endpoint accepts is an error, without the token.
	e.f.verifyStatus = http.StatusUnauthorized
	_, err = e.cf.VerifyToken(ctx)
	if err == nil || strings.Contains(err.Error(), apiToken) {
		t.Errorf("err = %v", err)
	}
}

func TestManagedRecordsAndTunnelRoutes(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	e.f.records = []fakeRecord{
		{ID: "a", Type: "CNAME", Name: "a.example.test", Content: "t", Comment: ManagedComment},
		{ID: "b", Type: "A", Name: "b.example.test", Content: "1.2.3.4"},
	}
	recs, err := e.cf.ManagedRecords(ctx, zoneID)
	if err != nil || len(recs) != 2 || !recs[0].Managed || recs[1].Managed || recs[0].ZoneID != zoneID {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	named, err := e.cf.HostRecords(ctx, zoneID, "b.example.test")
	if err != nil || len(named) != 1 || named[0].ID != "b" || named[0].Managed || named[0].ZoneID != zoneID {
		t.Fatalf("host records = %+v, %v", named, err)
	}
	e.f.ingress["tun-1"] = map[string]any{"ingress": []any{
		map[string]any{"hostname": "a.example.test", "service": "s"},
		map[string]any{"service": "http_status:404"},
	}}
	hosts, err := e.cf.TunnelRoutes(ctx, "tun-1")
	if err != nil || !slices.Equal(hosts, []string{"a.example.test"}) {
		t.Errorf("routes = %v, %v", hosts, err)
	}
}

func TestAuditContextAddsFieldsOrSilencesTheEntry(t *testing.T) {
	e := newCFEnv(t)
	ctx := WithAudit(context.Background(), map[string]any{"app": "shop", "deployment": "dep-1"})
	if err := e.cf.EnsureCNAME(ctx, zoneID, "app.example.test", "t"); err != nil {
		t.Fatal(err)
	}
	es := e.audit(t, "dns.change")
	if len(es) != 1 || es[0].Data["app"] != "shop" || es[0].Data["deployment"] != "dep-1" || es[0].Data["host"] != "app.example.test" {
		t.Fatalf("dns.change = %+v", es)
	}
	e.f.records = []fakeRecord{{ID: "m1", Type: "CNAME", Name: "x.example.test", Content: "o", Comment: ManagedComment}}
	if err := e.cf.DeleteRecord(WithoutAudit(context.Background()), zoneID, "m1"); err != nil {
		t.Fatal(err)
	}
	if es := e.audit(t, "dns.delete"); len(es) != 0 {
		t.Errorf("dns.delete entries = %d, want none", len(es))
	}
}

// The box's tailnet addresses go into tagged, DNS-only A and AAAA records:
// a tunnel's tagged CNAME of the host before is replaced, an untagged
// record refuses the host with no write, an old address goes, and
// DeleteAddresses takes only the tagged A and AAAA records.
func TestEnsureAddressesTaggedDNSOnly(t *testing.T) {
	e := newCFEnv(t)
	ctx := context.Background()
	v4, v6 := netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:115c:a1e0::7")
	e.f.records = []fakeRecord{{ID: "c1", Type: "CNAME", Name: "ops.example.test", Content: "tun-1.cfargotunnel.com", Proxied: true, Comment: ManagedComment}}
	if changed, err := e.cf.EnsureAddresses(ctx, zoneID, "ops.example.test", []netip.Addr{v4, v6}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	var got []string
	for _, r := range e.f.records {
		if r.Proxied || r.Comment != ManagedComment {
			t.Errorf("record %+v is proxied or untagged", r)
		}
		got = append(got, r.Type+" "+r.Content)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"A 100.64.0.7", "AAAA fd7a:115c:a1e0::7"}) {
		t.Fatalf("records %v", got)
	}
	if len(e.audit(t, "dns.change")) != 1 {
		t.Errorf("want one dns.change entry")
	}
	writes := len(e.f.writes)
	if changed, err := e.cf.EnsureAddresses(ctx, zoneID, "ops.example.test", []netip.Addr{v4, v6}); err != nil || changed || len(e.f.writes) != writes {
		t.Errorf("unchanged: %v, %v, %v", changed, err, e.f.writes[writes:])
	}
	if len(e.audit(t, "dns.change")) != 1 {
		t.Errorf("a call that changed nothing is audited")
	}
	// A new address replaces the old one.
	if _, err := e.cf.EnsureAddresses(ctx, zoneID, "ops.example.test", []netip.Addr{netip.MustParseAddr("100.64.0.8")}); err != nil {
		t.Fatal(err)
	}
	if len(e.f.records) != 1 || e.f.records[0].Content != "100.64.0.8" {
		t.Errorf("after a new address: %+v", e.f.records)
	}
	// Untagged: refused, nothing written.
	e.f.records = append(e.f.records, fakeRecord{ID: "u1", Type: "TXT", Name: "own.example.test", Content: "x"})
	writes = len(e.f.writes)
	if _, err := e.cf.EnsureAddresses(ctx, zoneID, "own.example.test", []netip.Addr{v4}); !errors.Is(err, ErrNotOurs) || len(e.f.writes) != writes {
		t.Errorf("an untagged record: %v, writes %v", err, e.f.writes[writes:])
	}
	// Delete: the tagged address alone.
	e.f.records = append(e.f.records, fakeRecord{ID: "u2", Type: "A", Name: "ops.example.test", Content: "192.0.2.9"})
	if err := e.cf.DeleteAddresses(ctx, zoneID, "ops.example.test"); err != nil {
		t.Fatal(err)
	}
	for _, r := range e.f.records {
		if r.Name == "ops.example.test" && r.Comment == ManagedComment {
			t.Errorf("left %+v", r)
		}
	}
	if !slices.ContainsFunc(e.f.records, func(r fakeRecord) bool { return r.ID == "u2" }) {
		t.Error("deleted an untagged record")
	}
}
