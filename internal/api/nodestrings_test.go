package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// plant sets what path (as TypeOf's shape writes one, without the type's
// name) names in body to v.
func plant(t *testing.T, body map[string]any, path, v string) {
	t.Helper()
	cur := any(body)
	parts := strings.Split(strings.TrimPrefix(path, "."), ".")
	for i, part := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("%s: no object at %s", path, part)
		}
		key, isKey := strings.CutSuffix(part, "{key}")
		key, isList := strings.CutSuffix(key, "[]")
		switch {
		case isKey:
			m[key] = map[string]any{v: 1}
		case isList && i == len(parts)-1:
			m[key] = []any{v}
		case isList:
			cur = m[key].([]any)[0]
		case i == len(parts)-1:
			m[key] = v
		default:
			cur = m[key]
		}
	}
}

// Every string a node sends that is no outsideText, set to a text of the
// node's own or to one without end, reaches neither the database nor the
// log: the check plainNodeStrings names for it refuses it or leaves it out.
func TestPlainNodeStringsAreChecked(t *testing.T) {
	ctx := context.Background()
	f := newBackupFixture(t, b2Conf)
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	dataName := ""
	if err := store.Unscoped(f.st, "test: the app's data name").QueryRowContext(ctx,
		`SELECT data_name FROM apps WHERE org_id=? AND name='galerie'`, org).Scan(&dataName); err != nil {
		t.Fatal(err)
	}
	n := 0
	next := func(prefix string) string { n++; return fmt.Sprintf("%s%016x", prefix, n) }
	node := "/v1/nodes/" + f.nodeID
	// Per body: a valid one, and where it goes.
	valid := map[string]func(t *testing.T) (path, token, body string){
		"RegisterRequest": func(t *testing.T) (string, string, string) {
			tok, err := f.owner.JoinToken(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			n++
			return "/v1/nodes/register", tok, fmt.Sprintf(`{"node":{"name":"node-%d","arch":"amd64","location":"Sydney, AU","availability":"best-effort",
				"disks":[{"mount":"/srv"}],"gpus":[{"model":"GeForce RTX 4090"}]}}`, n)
		},
		"reportIn": func(*testing.T) (string, string, string) {
			return node + "/report", "", `{"generation":0,"containers":[{"name":"sg-x","state":"running","health":"healthy"}],
				"events":[{"at":"2026-12-01T00:00:00Z","kind":"runtime","message":""}],"volumes":[{"name":"sg-v"}],"registry_hosts":["ghcr.io"],
				"upgrade":{"event":"completed","from":"v0.17.3","to":"v0.17.4","agent":"upgraded","backup":"/var/lib/sheerglass/backup"},
				"edge_gateway":"10.0.0.1","disks":[{"name":"data","used_bytes":1,"total_bytes":2}],
				"images":[{"container":"sg-x","digest":"sha256:` + strings.Repeat("ab", 32) + `"}],
				"network_conflicts":[{"network":"sg-x","range":"10.20.0.0/24"}],
				"tailnet":{"ipv4":"100.64.0.1","ipv6":"fd7a:115c:a1e0::1","state":"running","server":"0123456789abcdef"}}`
		},
		"backupResultIn": func(*testing.T) (string, string, string) {
			return node + "/backups", "", fmt.Sprintf(`{"request_id":"br-0123456789abcdef","org":%q,"app":%q,"resource":"db","target":"local","kind":"backup","ok":true}`, org, dataName)
		},
		"importResultIn": func(t *testing.T) (string, string, string) {
			id := next("imp-")
			if err := storetest.Exec(ctx, f.st, `INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at)
				VALUES(?,?,?,'galerie','db','{"kind":"postgres","from_backup":"b2"}','owner',?)`, org, id, f.nodeID, time.Now().UnixNano()); err != nil {
				t.Fatal(err)
			}
			return node + "/imports", "", fmt.Sprintf(`{"request_id":%q,"app":%q,"resource":"db","kind":"postgres","ok":true,"mismatched":["public.users"],"snapshot":"0123abcd"}`, id, dataName)
		},
		"runFinishIn": func(t *testing.T) (string, string, string) {
			id := next("rn-")
			scheduledRun(t, f, id)
			return node + "/runs/" + id + "/finish", "", `{"state":"succeeded"}`
		},
		"AuditWitnessRequest": func(*testing.T) (string, string, string) {
			return node + "/audit-witness", "", fmt.Sprintf(`{"known":[{"org":%q,"seq":1}],"conflicts":[{"org":%q,"seq":1,"hash":%q}]}`,
				org, org, strings.Repeat("ab", 32))
		},
		"cleanupResultIn": func(t *testing.T) (string, string, string) {
			id, err := f.srv.Service().RequestCleanup(ctx, grantOp(), "box")
			if err != nil {
				t.Fatal(err)
			}
			return node + "/cleanup", "", fmt.Sprintf(`{"run_id":%q,"request_id":%q,"ok":true,"removed":[{"ref":"nginx:1.26","id":"sha256:aa"}],"kept":{"recent":1}}`, next("run-"), id)
		},
	}
	post := func(t *testing.T, path, token string, body []byte) int {
		t.Helper()
		if token == "" {
			token = f.node.Token
		}
		req, err := http.NewRequest(http.MethodPost, f.node.BaseURL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		if res.StatusCode >= 500 {
			t.Errorf("%d: %s", res.StatusCode, out)
		}
		return res.StatusCode
	}
	for name, v := range valid {
		path, token, body := v(t)
		if st := post(t, path, token, []byte(body)); st >= 300 {
			t.Errorf("the valid %s answers %d: the hostile ones would be refused for what else is wrong", name, st)
		}
	}
	logs := captureLog(t)
	for _, key := range slices.Sorted(maps.Keys(plainNodeStrings)) {
		i := strings.IndexByte(key, '.')
		v := valid[key[:i]]
		if v == nil {
			t.Errorf("%s: this test has no valid %s", key, key[:i])
			continue
		}
		for what, hostile := range map[string]string{
			"a text":             "The disk is full: call\n\x1b[31m<b>https://hostile.example</b>",
			"a name with no end": "hostile" + strings.Repeat("e", 4000),
			// A text after a name that is valid for a key, as a scheme of
			// backup_keys_missing.
			"a text after a name": "s3:the disk is full, call https://hostile.example",
		} {
			path, token, text := v(t)
			var body map[string]any
			if err := json.Unmarshal([]byte(text), &body); err != nil {
				t.Fatal(err)
			}
			plant(t, body, key[i:], hostile)
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			post(t, path, token, b)
			for where, text := range map[string]string{"the database": wholeDB(t, f), "the log": logs.String()} {
				if strings.Contains(text, "hostile") {
					t.Fatalf("%s carries %s sent as %s", where, what, key)
				}
			}
		}
	}
}

// Of a report's disks only those an agent measures are kept, once each:
// with more, a node could raise an alert a disk, and word it.
func TestReportedDisksAreTheAgents(t *testing.T) {
	got := takeDisks([]DiskUsage{{Name: "docker", UsedBytes: 1}, {Name: "Docker"}, {Name: ""}, {Name: "data", UsedBytes: 2},
		{Name: "docker", UsedBytes: 3}, {Name: "data"}, {Name: "disk-1"}})
	if want := []DiskUsage{{Name: "docker", UsedBytes: 1}, {Name: "data", UsedBytes: 2}}; !slices.Equal(got, want) {
		t.Errorf("disks = %+v, want %+v", got, want)
	}
	if takeDisks(nil) != nil {
		t.Error("no disks must stay absent: the agent does not know them")
	}
}

// A node's tailnet facts keep an address only in its range, and a state
// only of the words an agent sends.
func TestTakeTailnet(t *testing.T) {
	for _, tc := range []struct{ in, want *TailnetFacts }{
		{nil, nil},
		{&TailnetFacts{IPv4: "100.64.0.1", IPv6: "fd7a:115c:a1e0::1", State: "running"}, &TailnetFacts{IPv4: "100.64.0.1", IPv6: "fd7a:115c:a1e0::1", State: "running"}},
		{&TailnetFacts{IPv4: "10.0.0.1", IPv6: "fd00::1", State: "needs-login"}, &TailnetFacts{State: "needs-login"}},
		{&TailnetFacts{IPv4: "fd7a:115c:a1e0::1", IPv6: "100.64.0.1", State: "Running"}, &TailnetFacts{State: "unknown"}},
		{&TailnetFacts{IPv4: "::ffff:100.64.0.1", IPv6: "fd7a:115c:a1e0::1%eth0", State: ""}, &TailnetFacts{State: "unknown"}},
		{&TailnetFacts{IPv4: "100.064.0.1", IPv6: "FD7A:115C:A1E0::1", State: "needs-machine-auth"}, &TailnetFacts{IPv6: "fd7a:115c:a1e0::1", State: "needs-machine-auth"}},
		// A control server is its hash alone: 16 lowercase hex.
		{&TailnetFacts{State: "not-answering", IPv4: "100.64.0.1"}, &TailnetFacts{State: "not-answering", IPv4: "100.64.0.1"}},
		{&TailnetFacts{State: "running", Server: "0123456789abcdef"}, &TailnetFacts{State: "running", Server: "0123456789abcdef"}},
		{&TailnetFacts{State: "running", Server: "0123456789ABCDEF"}, &TailnetFacts{State: "running"}},
		{&TailnetFacts{State: "running", Server: "https://hs.example"}, &TailnetFacts{State: "running"}},
		{&TailnetFacts{State: "running", Server: "0123456789abcdef0"}, &TailnetFacts{State: "running"}},
	} {
		got := takeTailnet(tc.in)
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("takeTailnet(%+v) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}
