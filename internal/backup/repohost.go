package backup

import (
	"net"
	"net/url"
	"strings"
)

// RepoHost is the host that restic reaches for repo, a backup target's
// repository: "" with known for a local folder, which it reaches through no
// network. known is false when the host can't be told from the repository
// and getenv (an rclone remote, a swift or azure target whose environment
// names no endpoint, a backend this release does not know): a caller that
// must keep a range clear of it treats it as unknown, never as none. b2 and
// gs reach their provider's service, named here. It reads no credential: a
// password in the URL is never part of what it returns.
func RepoHost(repo string, getenv func(string) string) (host string, known bool) {
	if !isURL(repo) {
		return "", true
	}
	scheme, rest, _ := strings.Cut(repo, ":")
	switch scheme {
	case "rest":
		return urlHost(rest)
	case "sftp":
		if strings.HasPrefix(rest, "//") {
			return urlHost("sftp:" + rest)
		}
		// sftp:user@host:/path, or [host]:/path
		hp, _, ok := strings.Cut(rest, ":/")
		if !ok {
			hp, _, _ = strings.Cut(rest, ":")
		}
		if i := strings.LastIndex(hp, "@"); i >= 0 {
			hp = hp[i+1:]
		}
		hp = strings.TrimSuffix(strings.TrimPrefix(hp, "["), "]")
		return hp, hp != ""
	case "s3":
		if strings.Contains(rest, "://") {
			return urlHost(rest)
		}
		h, _, _ := strings.Cut(rest, "/")
		if h == "" {
			return "", false
		}
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		return h, true
	case "b2":
		return "api.backblazeb2.com", true
	case "gs":
		return "storage.googleapis.com", true
	case "azure":
		name := getenv("AZURE_ACCOUNT_NAME")
		if name == "" {
			return "", false
		}
		suffix := getenv("AZURE_ENDPOINT_SUFFIX")
		if suffix == "" {
			suffix = "core.windows.net"
		}
		return name + ".blob." + suffix, true
	case "swift":
		for _, k := range []string{"OS_AUTH_URL", "ST_AUTH"} {
			if v := getenv(k); v != "" {
				return urlHost(v)
			}
		}
		return "", false
	}
	return "", false
}

// urlHost is the host of the URL s, known when it has one.
func urlHost(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	return u.Hostname(), true
}
