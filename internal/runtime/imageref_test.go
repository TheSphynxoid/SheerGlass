package runtime

import (
	"strings"
	"testing"
)

func TestParseImageRef(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	for ref, want := range map[string]ImageRef{
		"nginx":                          {"docker.io/library/nginx", "docker.io/library/nginx:latest", ""},
		"docker.io/library/nginx:latest": {"docker.io/library/nginx", "docker.io/library/nginx:latest", ""},
		"nginx@" + d:                     {"docker.io/library/nginx", "", "docker.io/library/nginx@" + d},
		"example.net:5000/a/b:v1":        {"example.net:5000/a/b", "example.net:5000/a/b:v1", ""},
		"example.net/a/b:v1@" + d:        {"example.net/a/b", "example.net/a/b:v1", "example.net/a/b@" + d},
		"Not A Ref":                      {"", "Not A Ref", ""},
	} {
		if got := ParseImageRef(ref); got != want {
			t.Errorf("%s = %+v, want %+v", ref, got, want)
		}
	}
}
