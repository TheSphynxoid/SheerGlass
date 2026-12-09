package api

import (
	"strings"
	"testing"
)

func TestRedirectURIRules(t *testing.T) {
	for _, tc := range []struct {
		uri string
		ok  bool
	}{
		{"http://localhost:4312/cb", true},
		{"http://127.0.0.1/cb", true},
		{"http://127.0.0.1:9/cb?x=1", true},
		{"http://[::1]:8080/cb", true},
		{"https://app.example.net/cb", true},
		{"com.example.app:/cb", true},
		{"http://example.net/cb", false},
		{"http://127.0.0.2/cb", false},
		{"https://u@example.net/", false},
		{"https://u:p@example.net/", false},
		{"https://example.net/#x", false},
		{"https://example.net/#", false},
		{"https://*.example.net/cb", false},
		{"https:///cb", false},
		{"javascript:x", false},
		{"JavaScript:alert(1)", false},
		{"data:text/html,x", false},
		{"file:///etc/passwd", false},
		{"myapp:/cb", false},
		{"/relative/cb", false},
		{"", false},
		{"https://example.net/" + strings.Repeat("a", 2100), false},
	} {
		err := validRedirectURI(tc.uri)
		if (err == nil) != tc.ok {
			t.Errorf("validRedirectURI(%q) = %v, want ok=%v", tc.uri, err, tc.ok)
		}
	}
}
