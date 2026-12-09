package api

import (
	"net/url"
	"strings"
	"testing"
)

func canon(t *testing.T, body string, secrets ...string) (string, string) {
	t.Helper()
	m, h, err := canonicalRequest(HeldRequest{Method: "PUT", Pattern: "PUT /v1/apps/{app}/secrets/{name}",
		Path: map[string]string{"name": "A", "app": "galerie"}, Query: url.Values{"b": {"2", "1"}, "a": {"x"}}, Body: []byte(body)}, secrets)
	if err != nil {
		t.Fatal(err)
	}
	return string(m), h
}

func TestCanonicalRequestStable(t *testing.T) {
	_, h1 := canon(t, `{"value":"s3cret","b":1,"a":{"y":2,"x":[1, 2]}}`, "value")
	_, h2 := canon(t, "{ \"a\": {\"x\":[1,2], \"y\":2},\n \"value\": \"s3cret\", \"b\": 1 }", "value")
	if h1 != h2 {
		t.Errorf("key order and whitespace changed the hash")
	}
	_, h3 := canon(t, `{"value":"s3cret","b":2,"a":{"y":2,"x":[1,2]}}`, "value")
	if h1 == h3 {
		t.Errorf("a changed value kept the hash")
	}
	_, h4 := canon(t, `{"value":"s3cret!","b":1,"a":{"y":2,"x":[1,2]}}`, "value")
	if h1 == h4 {
		t.Errorf("a changed secret value kept the hash")
	}
	masked, _ := canon(t, `{"value":"s3cret","b":1}`, "value")
	if strings.Contains(masked, "s3cret") || !strings.Contains(masked, `"value":"••••"`) {
		t.Errorf("masked = %s", masked)
	}
	if !strings.Contains(masked, `"query":{"a":["x"],"b":["1","2"]}`) {
		t.Errorf("query not sorted: %s", masked)
	}
	// A dotted secret path names a key that holds dots, and nested keys.
	m, _ := canon(t, `{"values":{"cloudflare.api_token":"tokval","other":"ok"},"env":{"T":"zz"}}`, "values.cloudflare.api_token", "env.T")
	if strings.Contains(m, "tokval") || strings.Contains(m, "zz") || !strings.Contains(m, `"other":"ok"`) {
		t.Errorf("masked = %s", m)
	}
	// Non-JSON bodies are hashed as bytes and never shown.
	m1, hr1 := canon(t, "raw-bytes-1")
	_, hr2 := canon(t, "raw-bytes-2")
	if hr1 == hr2 || strings.Contains(m1, "raw-bytes") {
		t.Errorf("raw body: %s", m1)
	}
}

func TestCanonicalSecretKeysIgnoreCase(t *testing.T) {
	_, base := canon(t, `{"value":"s3cret"}`, "value")
	cases := []struct {
		name, a, b string
		fields     []string
	}{
		{"Value", `{"Value":"s3cret"}`, `{"Value":"s3cres"}`, []string{"value"}},
		{"VALUE", `{"VALUE":"s3cret"}`, `{"VALUE":"s3cres"}`, []string{"value"}},
		{"ENV", `{"ENV":{"TOKEN":"s3cret"}}`, `{"ENV":{"TOKEN":"s3cres"}}`, []string{"env.TOKEN"}},
		{"Values", `{"Values":{"Cloudflare.API_token":"s3cret"}}`, `{"Values":{"Cloudflare.API_token":"s3cres"}}`, []string{"values.cloudflare.api_token"}},
		{"both", `{"value":"s3cret","Value":"s3cret"}`, `{"value":"s3cret","Value":"s3cres"}`, []string{"value"}},
	}
	for _, c := range cases {
		m, h := canon(t, c.a, c.fields...)
		if strings.Contains(m, "s3cret") {
			t.Errorf("%s: masked carries the secret: %s", c.name, m)
		}
		if _, h2 := canon(t, c.b, c.fields...); h == h2 {
			t.Errorf("%s: hash ignores a changed secret", c.name)
		}
	}
	// With both spellings, changing the first one changes the hash too.
	_, h1 := canon(t, `{"value":"s3cret","Value":"s3cret"}`, "value")
	_, h2 := canon(t, `{"value":"s3cres","Value":"s3cret"}`, "value")
	if h1 == h2 || h1 == base {
		t.Errorf("both-keys hashes: %s %s %s", h1, h2, base)
	}
}
