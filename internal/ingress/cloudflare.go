package ingress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// Cloudflare manages SheerGlass's tunnel and the DNS records it owns.
type Cloudflare interface {
	// EnsureTunnel returns the remote-managed tunnel called name, creating
	// it if missing, and its connector token (a secret).
	EnsureTunnel(ctx context.Context, name string) (id, token string, err error)
	// PutTunnelIngress routes hosts to service, then everything else to 404.
	PutTunnelIngress(ctx context.Context, id string, hosts []string, service string) error
	// EnsureCNAME points host at target (proxied) through a record tagged
	// ManagedComment. A record for host without that tag is ErrNotOurs and
	// is never changed.
	EnsureCNAME(ctx context.Context, zoneID, host, target string) error
	// EnsureAddresses points host at addrs (the box's tailnet addresses)
	// through DNS-only (never proxied) A and AAAA records tagged
	// ManagedComment, one for each address, removing a tagged record of
	// host that is no longer one of them. A record for host without that
	// tag is ErrNotOurs, and nothing is changed. changed says whether a
	// record was written or removed.
	EnsureAddresses(ctx context.Context, zoneID, host string, addrs []netip.Addr) (changed bool, err error)
	// DeleteAddresses removes host's tagged A and AAAA records; any other
	// record of host is left alone.
	DeleteAddresses(ctx context.Context, zoneID, host string) error
	// ListZones returns every zone the token can see.
	ListZones(ctx context.Context) ([]Zone, error)
	// VerifyToken checks the API token and the permissions SheerGlass needs.
	VerifyToken(ctx context.Context) (TokenCheck, error)
	// ManagedRecords returns the DNS records of a zone, each flagged with
	// whether SheerGlass owns it.
	ManagedRecords(ctx context.Context, zoneID string) ([]Record, error)
	// HostRecords returns the zone's DNS records named host (any type,
	// tagged or not), each flagged with whether SheerGlass owns it.
	HostRecords(ctx context.Context, zoneID, host string) ([]Record, error)
	// DeleteRecord deletes one record of a zone, but only a tagged one:
	// any other is ErrNotOurs and is left alone.
	DeleteRecord(ctx context.Context, zoneID, id string) error
	// TunnelRoutes returns the hosts in the tunnel's ingress.
	TunnelRoutes(ctx context.Context, tunnelID string) ([]string, error)
}

// Zone is a Cloudflare zone (a domain).
type Zone struct{ ID, Name, Status string }

// TokenCheck is the result of VerifyToken. Missing names permissions the
// token lacks, such as "Zone:Read".
type TokenCheck struct {
	Active  bool
	Missing []string
}

// Record is a DNS record of a zone. Managed means its comment is
// ManagedComment.
type Record struct {
	ID, ZoneID, Name, Type, Content, Comment string
	Managed                                  bool
	Created, Modified                        time.Time
}

// ManagedComment tags the DNS records SheerGlass owns.
const ManagedComment = "managed-by: sheerglass"

// ErrNotOurs is returned for a DNS record SheerGlass did not create.
var ErrNotOurs = errors.New("dns record exists and is not managed by SheerGlass")

// DefaultCloudflareURL is the Cloudflare v4 API.
const DefaultCloudflareURL = "https://api.cloudflare.com/client/v4"

// auditActor is the actor of tunnel.change and dns.change entries.
const auditActor = "sheerglass"

// CloudflareAPI is Cloudflare over its v4 REST API. The API token comes
// from Token on every call (the vault: a rotated token applies at the next
// call) and never appears in errors, logs or audit entries; neither does a
// tunnel token. Every change it makes appends tunnel.change or dns.change
// to Log for Org.
type CloudflareAPI struct {
	BaseURL   string
	AccountID string
	Token     func(context.Context) (string, error)
	HTTP      *http.Client
	Log       *audit.Log
	Org       string
}

var _ Cloudflare = (*CloudflareAPI)(nil)

// NewCloudflare returns a client for an account whose API token
// token returns, auditing to log for org (the organisation that owns the
// account).
func NewCloudflare(accountID string, token func(context.Context) (string, error), log *audit.Log, org string) *CloudflareAPI {
	return &CloudflareAPI{
		BaseURL: DefaultCloudflareURL, AccountID: accountID,
		Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}, Log: log, Org: org,
	}
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []apiError      `json:"errors"`
	Result  json.RawMessage `json:"result"`
	Info    struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// httpError is a failed API call; Status is its HTTP status.
type httpError struct {
	Status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

// call sends one API request and decodes its result into out (if non-nil).
// Errors carry the method, path and Cloudflare's messages, never the token.
func (c *CloudflareAPI) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	_, err := c.do(ctx, method, path, query, body, out)
	return err
}

// do is call, and returns the response's total_pages (0 when absent).
func (c *CloudflareAPI) do(ctx context.Context, method, path string, query url.Values, body, out any) (int, error) {
	if c.Token == nil {
		return 0, errors.New("cloudflare: no api token source")
	}
	token, err := c.Token(ctx)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: read the api token: %w", err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return 0, errors.New("cloudflare: the api token is empty (set cloudflare.api_token)")
	}
	u := strings.TrimSuffix(c.BaseURL, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("cloudflare: %s %s: %w", method, path, err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: %s %s: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	var env envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&env); err != nil {
		return 0, fmt.Errorf("cloudflare: %s %s: HTTP %d: undecodable response", method, path, resp.StatusCode)
	}
	if !env.Success || resp.StatusCode >= 300 {
		var msgs []string
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%d %s", e.Code, e.Message))
		}
		return 0, &httpError{Status: resp.StatusCode,
			msg: fmt.Sprintf("cloudflare: %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.Join(msgs, "; "))}
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return 0, fmt.Errorf("cloudflare: %s %s: decode result: %w", method, path, err)
		}
	}
	return env.Info.TotalPages, nil
}

func (c *CloudflareAPI) audit(ctx context.Context, action, target string, data map[string]any) error {
	if c.Log == nil {
		return nil
	}
	var extra map[string]any
	if a, ok := ctx.Value(auditKey{}).(auditCtx); ok {
		if a.quiet {
			return nil
		}
		extra = a.extra
	}
	if len(extra) > 0 {
		merged := map[string]any{}
		for k, v := range extra {
			merged[k] = v
		}
		for k, v := range data {
			merged[k] = v
		}
		data = merged
	}
	_, err := c.Log.Append(ctx, audit.Entry{OrgID: c.Org, Actor: auditActor, Action: action, Target: target, Data: data})
	return err
}

type auditKey struct{}

type auditCtx struct {
	quiet bool
	extra map[string]any
}

// WithAudit returns ctx for calls whose tunnel.change and dns.change
// entries carry extra (such as the app and deployment that caused them)
// besides their own fields.
func WithAudit(ctx context.Context, extra map[string]any) context.Context {
	return context.WithValue(ctx, auditKey{}, auditCtx{extra: extra})
}

// WithoutAudit returns ctx for a call whose entry the caller writes itself
// (as another actor, with its own outcome): the client appends none.
func WithoutAudit(ctx context.Context) context.Context {
	return context.WithValue(ctx, auditKey{}, auditCtx{quiet: true})
}

func (c *CloudflareAPI) tunnelsPath() string {
	return "/accounts/" + url.PathEscape(c.AccountID) + "/cfd_tunnel"
}

// EnsureTunnel finds the live tunnel called name or creates it
// (remote-managed: config_src "cloudflare"), and returns its token.
func (c *CloudflareAPI) EnsureTunnel(ctx context.Context, name string) (string, string, error) {
	var found []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.call(ctx, http.MethodGet, c.tunnelsPath(), url.Values{"name": {name}, "is_deleted": {"false"}}, nil, &found); err != nil {
		return "", "", err
	}
	for _, t := range found {
		if t.Name != name {
			continue
		}
		var token string
		if err := c.call(ctx, http.MethodGet, c.tunnelsPath()+"/"+url.PathEscape(t.ID)+"/token", nil, nil, &token); err != nil {
			return "", "", err
		}
		return t.ID, token, nil
	}
	var created struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := c.call(ctx, http.MethodPost, c.tunnelsPath(), nil,
		map[string]any{"name": name, "config_src": "cloudflare"}, &created); err != nil {
		return "", "", err
	}
	if created.ID == "" {
		return "", "", fmt.Errorf("cloudflare: create tunnel %s: no id in response", name)
	}
	if err := c.audit(ctx, "tunnel.change", name, map[string]any{"tunnel": name, "action": "create"}); err != nil {
		return "", "", err
	}
	if created.Token == "" {
		if err := c.call(ctx, http.MethodGet, c.tunnelsPath()+"/"+url.PathEscape(created.ID)+"/token", nil, nil, &created.Token); err != nil {
			return "", "", err
		}
	}
	return created.ID, created.Token, nil
}

type ingressRule struct {
	Hostname string `json:"hostname,omitempty"`
	Service  string `json:"service"`
}

type tunnelConfig struct {
	Ingress []ingressRule `json:"ingress"`
}

// PutTunnelIngress sets the tunnel's routes to hosts (sorted) -> service
// plus a final http_status:404, writing only when they differ.
func (c *CloudflareAPI) PutTunnelIngress(ctx context.Context, id string, hosts []string, service string) error {
	hs := slices.Clone(hosts)
	slices.Sort(hs)
	hs = slices.Compact(hs)
	want := tunnelConfig{}
	for _, h := range hs {
		want.Ingress = append(want.Ingress, ingressRule{Hostname: h, Service: service})
	}
	want.Ingress = append(want.Ingress, ingressRule{Service: "http_status:404"})

	path := c.tunnelsPath() + "/" + url.PathEscape(id) + "/configurations"
	var cur struct {
		Config *tunnelConfig `json:"config"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &cur); err != nil {
		return err
	}
	if cur.Config != nil && slices.Equal(cur.Config.Ingress, want.Ingress) {
		return nil
	}
	if err := c.call(ctx, http.MethodPut, path, nil, map[string]any{"config": want}, nil); err != nil {
		return err
	}
	return c.audit(ctx, "tunnel.change", id, map[string]any{"tunnel": id, "action": "ingress", "hosts": hs})
}

type dnsRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl,omitempty"`
	Comment string `json:"comment"`
}

// EnsureCNAME creates host's tagged, proxied CNAME to target, or updates a
// tagged record that differs. Any other record for host (no tag, another
// tag, several records) is refused with no write.
func (c *CloudflareAPI) EnsureCNAME(ctx context.Context, zoneID, host, target string) error {
	path := recordsPath(zoneID)
	var recs []dnsRecord
	if err := c.call(ctx, http.MethodGet, path, url.Values{"name": {host}}, nil, &recs); err != nil {
		return err
	}
	for _, r := range recs {
		if r.Comment != ManagedComment {
			return fmt.Errorf("%s (%s record): %w", host, r.Type, ErrNotOurs)
		}
	}
	if len(recs) > 1 {
		return fmt.Errorf("cloudflare: %s has %d records; expected at most one", host, len(recs))
	}
	want := dnsRecord{Type: "CNAME", Name: host, Content: target, Proxied: true, TTL: 1, Comment: ManagedComment}
	if len(recs) == 0 {
		if err := c.call(ctx, http.MethodPost, path, nil, want, nil); err != nil {
			return err
		}
		return c.audit(ctx, "dns.change", host, map[string]any{"host": host, "action": "create", "target": target})
	}
	cur := recs[0]
	if cur.Type == "CNAME" && cur.Content == target && cur.Proxied {
		return nil
	}
	if err := c.call(ctx, http.MethodPut, path+"/"+url.PathEscape(cur.ID), nil, want, nil); err != nil {
		return err
	}
	return c.audit(ctx, "dns.change", host, map[string]any{"host": host, "action": "update", "target": target})
}

// EnsureAddresses makes host's records the tagged, DNS-only A and AAAA
// records of addrs: each missing one is created, each tagged record of
// host that is none of them (a tunnel's CNAME before, an old address) is
// removed, after. Any untagged record of host refuses it with no write.
func (c *CloudflareAPI) EnsureAddresses(ctx context.Context, zoneID, host string, addrs []netip.Addr) (bool, error) {
	if len(addrs) == 0 {
		return false, fmt.Errorf("cloudflare: %s: no address to point at", host)
	}
	made, gone, err := c.ensureAddresses(ctx, zoneID, host, addrs)
	if changed := len(made)+len(gone) > 0; err != nil || !changed {
		return changed, err
	}
	targets := make([]string, len(addrs))
	for i, a := range addrs {
		targets[i] = a.Unmap().String()
	}
	return true, c.audit(ctx, "dns.change", host, map[string]any{"host": host, "action": "addresses", "target": strings.Join(targets, ","), "proxied": false})
}

// ensureAddresses is EnsureAddresses' writes: the records made and the ids
// of those removed.
func (c *CloudflareAPI) ensureAddresses(ctx context.Context, zoneID, host string, addrs []netip.Addr) (made, gone []string, err error) {
	path := recordsPath(zoneID)
	var recs []dnsRecord
	if err := c.call(ctx, http.MethodGet, path, url.Values{"name": {host}}, nil, &recs); err != nil {
		return nil, nil, err
	}
	for _, r := range recs {
		if r.Comment != ManagedComment {
			return nil, nil, fmt.Errorf("%s (%s record): %w", host, r.Type, ErrNotOurs)
		}
	}
	addrType := func(a netip.Addr) string {
		if a.Is4() {
			return "A"
		}
		return "AAAA"
	}
	var want []dnsRecord
	for _, a := range addrs {
		a = a.Unmap()
		want = append(want, dnsRecord{Type: addrType(a), Name: host, Content: a.String(), Proxied: false, TTL: 1, Comment: ManagedComment})
	}
	same := func(a, b dnsRecord) bool {
		return a.Type == b.Type && a.Content == b.Content && !a.Proxied && !b.Proxied
	}
	for _, w := range want {
		if slices.ContainsFunc(recs, func(r dnsRecord) bool { return same(r, w) }) {
			continue
		}
		// An old CNAME of the host is removed first: no other record may
		// stand beside one.
		for _, r := range recs {
			if r.Type == "CNAME" && !slices.Contains(gone, r.ID) {
				if err := c.call(ctx, http.MethodDelete, path+"/"+url.PathEscape(r.ID), nil, nil, nil); err != nil {
					return made, gone, err
				}
				gone = append(gone, r.ID)
			}
		}
		if err := c.call(ctx, http.MethodPost, path, nil, w, nil); err != nil {
			return made, gone, err
		}
		made = append(made, w.Type+" "+w.Content)
	}
	for _, r := range recs {
		if slices.Contains(gone, r.ID) || slices.ContainsFunc(want, func(w dnsRecord) bool { return same(r, w) }) {
			continue
		}
		if err := c.call(ctx, http.MethodDelete, path+"/"+url.PathEscape(r.ID), nil, nil, nil); err != nil {
			return made, gone, err
		}
		gone = append(gone, r.ID)
	}
	return made, gone, nil
}

// DeleteAddresses deletes host's tagged A and AAAA records. A record of
// host without the tag, or of another type, is left alone.
func (c *CloudflareAPI) DeleteAddresses(ctx context.Context, zoneID, host string) error {
	path := recordsPath(zoneID)
	var recs []dnsRecord
	if err := c.call(ctx, http.MethodGet, path, url.Values{"name": {host}}, nil, &recs); err != nil {
		return err
	}
	n := 0
	for _, r := range recs {
		if r.Comment != ManagedComment || (r.Type != "A" && r.Type != "AAAA") {
			continue
		}
		if err := c.call(ctx, http.MethodDelete, path+"/"+url.PathEscape(r.ID), nil, nil, nil); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return nil
	}
	return c.audit(ctx, "dns.change", host, map[string]any{"host": host, "action": "delete addresses"})
}

func recordsPath(zoneID string) string {
	return "/zones/" + url.PathEscape(zoneID) + "/dns_records"
}

const pageSize = 50

// listAll gets every page of path into one list, in order.
func listAll[T any](ctx context.Context, c *CloudflareAPI, path string) ([]T, error) {
	var all []T
	for page := 1; ; page++ {
		var got []T
		q := url.Values{"page": {fmt.Sprint(page)}, "per_page": {fmt.Sprint(pageSize)}}
		pages, err := c.do(ctx, http.MethodGet, path, q, nil, &got)
		if err != nil {
			return nil, err
		}
		all = append(all, got...)
		if page >= pages || len(got) == 0 {
			return all, nil
		}
	}
}

// ListZones returns every zone the token can see.
func (c *CloudflareAPI) ListZones(ctx context.Context) ([]Zone, error) {
	zs, err := listAll[struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}](ctx, c, "/zones")
	if err != nil {
		return nil, err
	}
	out := make([]Zone, 0, len(zs))
	for _, z := range zs {
		out = append(out, Zone{ID: z.ID, Name: z.Name, Status: z.Status})
	}
	return out, nil
}

// VerifyToken checks that the token is active, then probes the zone list
// to see whether it can read zones. A user-owned token verifies at
// /user/tokens/verify; an account-owned one is refused there (401, 403 or
// 404) and verifies at /accounts/<AccountID>/tokens/verify. When both
// refuse it, the error is the user endpoint's.
func (c *CloudflareAPI) VerifyToken(ctx context.Context) (TokenCheck, error) {
	var tok struct {
		Status string `json:"status"`
	}
	if err := c.call(ctx, http.MethodGet, "/user/tokens/verify", nil, nil, &tok); err != nil {
		var he *httpError
		if c.AccountID == "" || !errors.As(err, &he) ||
			(he.Status != http.StatusUnauthorized && he.Status != http.StatusForbidden && he.Status != http.StatusNotFound) {
			return TokenCheck{}, err
		}
		path := "/accounts/" + url.PathEscape(c.AccountID) + "/tokens/verify"
		if c.call(ctx, http.MethodGet, path, nil, nil, &tok) != nil {
			return TokenCheck{}, err
		}
	}
	check := TokenCheck{Active: tok.Status == "active"}
	if !check.Active {
		return check, nil
	}
	err := c.call(ctx, http.MethodGet, "/zones", url.Values{"per_page": {"1"}}, nil, nil)
	var he *httpError
	switch {
	case errors.As(err, &he) && (he.Status == http.StatusForbidden || he.Status == http.StatusUnauthorized):
		check.Missing = append(check.Missing, "Zone:Read")
	case err != nil:
		return check, err
	}
	return check, nil
}

type cfRecord struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Content  string    `json:"content"`
	Comment  string    `json:"comment"`
	Created  time.Time `json:"created_on"`
	Modified time.Time `json:"modified_on"`
}

func (r cfRecord) record(zoneID string) Record {
	return Record{ID: r.ID, ZoneID: zoneID, Name: r.Name, Type: r.Type, Content: r.Content, Comment: r.Comment,
		Managed: r.Comment == ManagedComment, Created: r.Created, Modified: r.Modified}
}

// ManagedRecords returns the zone's DNS records, flagged with Managed.
func (c *CloudflareAPI) ManagedRecords(ctx context.Context, zoneID string) ([]Record, error) {
	rs, err := listAll[cfRecord](ctx, c, recordsPath(zoneID))
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.record(zoneID))
	}
	return out, nil
}

// HostRecords returns the zone's records named host, flagged with Managed.
func (c *CloudflareAPI) HostRecords(ctx context.Context, zoneID, host string) ([]Record, error) {
	var rs []cfRecord
	if err := c.call(ctx, http.MethodGet, recordsPath(zoneID), url.Values{"name": {host}}, nil, &rs); err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.record(zoneID))
	}
	return out, nil
}

// DeleteRecord deletes the record id of the zone if it is tagged
// ManagedComment; any other is ErrNotOurs, with no write.
func (c *CloudflareAPI) DeleteRecord(ctx context.Context, zoneID, id string) error {
	path := recordsPath(zoneID) + "/" + url.PathEscape(id)
	var rec cfRecord
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &rec); err != nil {
		return err
	}
	if rec.Comment != ManagedComment {
		return fmt.Errorf("%s (%s record): %w", rec.Name, rec.Type, ErrNotOurs)
	}
	if err := c.call(ctx, http.MethodDelete, path, nil, nil, nil); err != nil {
		return err
	}
	return c.audit(ctx, "dns.delete", rec.Name, map[string]any{"host": rec.Name, "zone": zoneID, "outcome": "done"})
}

// TunnelRoutes returns the hosts in the tunnel's ingress.
func (c *CloudflareAPI) TunnelRoutes(ctx context.Context, tunnelID string) ([]string, error) {
	var cur struct {
		Config *tunnelConfig `json:"config"`
	}
	if err := c.call(ctx, http.MethodGet, c.tunnelsPath()+"/"+url.PathEscape(tunnelID)+"/configurations", nil, nil, &cur); err != nil {
		return nil, err
	}
	var hosts []string
	if cur.Config != nil {
		for _, r := range cur.Config.Ingress {
			if r.Hostname != "" {
				hosts = append(hosts, r.Hostname)
			}
		}
	}
	return hosts, nil
}
