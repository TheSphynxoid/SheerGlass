package runtime

import (
	"strings"
	"testing"
)

func TestRepoDigest(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	o := "sha256:" + strings.Repeat("cd", 32)
	for _, tc := range []struct {
		ref     string
		digests []string
		want    string
	}{
		{"nginx:1.27", []string{"nginx@" + d}, d},
		{"docker.io/library/nginx:1.27", []string{"other@" + o, "nginx@" + d}, d},
		{"example.net/a/b:1", []string{"example.net/a/c@" + o}, ""},
		{"example.net/a/b@" + o, []string{"example.net/a/b@" + d}, o},
		{"local:1", nil, ""},
	} {
		if got := RepoDigest(tc.ref, tc.digests); got != tc.want {
			t.Errorf("RepoDigest(%q, %q) = %q, want %q", tc.ref, tc.digests, got, tc.want)
		}
	}
}
