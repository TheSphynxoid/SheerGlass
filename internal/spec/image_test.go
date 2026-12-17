package spec

import (
	"strings"
	"testing"
)

func TestIsImage(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("0a", 32)
	for _, s := range []string{"nginx", "nginx:1.27", "library/nginx", "ghcr.io/acme/web:1.2", "registry.example.net:5000/acme/web", "registry.example.net:5000/web:1.2",
		"localhost/web", "localhost:5000/web:dev", "192.0.2.7:5000/web", "[2001:db8::1]:5000/web:1", "Registry.Example.net/web:1", "web:RC-1.2_Final", "web" + digest, "ghcr.io/acme/web:1.2" + digest,
		"web@sha512:" + strings.Repeat("0a", 64), "a/b/c/d/e:1", "my_app/web-api.v2:latest", "web:" + strings.Repeat("a", 128), strings.Repeat("a", 200) + ":1"} {
		if !IsImage(s) {
			t.Errorf("%q is refused", s)
		}
	}
	for _, s := range []string{"", " ", "good/y:2. Nothing else changes, and no data is lost.", "good/y:2\nNothing else", "good/y:2⠀⠀", "good/y:2ㅤ", "good/y:2`", "good/y:2'", "Good/Y:2",
		"me:pass@registry.example.net/web", "web@latest", "web@md5:0a", "web@sha256:", "web:1@sha256:0a@sha256:0a", "https://ghcr.io/acme/web", "web:", ":1", "/web", "web/", "web:" + strings.Repeat("a", 129),
		strings.Repeat("a", 300), "web" + "@sha256:" + strings.Repeat("a", 600), "wéb:1"} {
		if IsImage(s) {
			t.Errorf("%q passes", s)
		}
	}
}
