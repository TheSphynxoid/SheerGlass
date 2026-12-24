package backup

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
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

// RepoHosts tells the host restic reaches for a repository whose URL names
// it only by a name in a local tool's config: an sftp host alias of ssh's
// config (what `ssh -G` makes of it), or an rclone remote (what `rclone
// config dump` gives for it, through crypt, alias and like remotes that
// wrap another). The tools run as the node's agent, as restic runs them for
// a backup. Where neither can tell, Declared (agent.yaml backup_hosts)
// names the host. Nothing of a tool's config but the host is kept or said.
type RepoHosts struct {
	Getenv func(string) string
	// Output runs a local program without a shell and returns what it
	// printed; nil consults no tool, and an alias or a remote is then
	// told only by Declared.
	Output func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Declared maps an sftp host alias or an rclone remote's name to the
	// host it reaches (agent.yaml backup_hosts).
	Declared map[string]string
}

// declareHint is how an operator names a host no tool can tell.
const declareHint = "; name the host it reaches under backup_hosts in the node's agent.yaml"

// rcloneName is the name of a remote in rclone's config as a node takes it:
// no leading -, and none of the , = : or space of a remote given on the spot
// or of options added to a name (rclone's connection strings), which can
// make rclone run a program.
var rcloneName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// RcloneRemoteOK refuses an rclone: repository unless its remote is a name of
// rclone's config (rcloneName); any other repository passes. The error never
// repeats the repository.
func RcloneRemoteOK(repo string) error {
	scheme, rest, _ := strings.Cut(repo, ":")
	if scheme != "rclone" {
		return nil
	}
	name, _, _ := strings.Cut(rest, ":")
	if !rcloneName.MatchString(name) {
		return errors.New("an rclone repository must name a remote of rclone's config (letters, digits, _ . -): one given on the spot, or with options in its name, is refused")
	}
	return nil
}

// rcloneWraps are the rclone backends whose "remote" is another remote (or
// a local path) that they reach through.
var rcloneWraps = map[string]bool{"crypt": true, "alias": true, "chunker": true, "compress": true, "hasher": true, "cache": true}

// Host is RepoHost for repo, an sftp host alias and an rclone remote told
// as above. Unknown, why says what keeps the host from being told and how
// to name it.
func (h RepoHosts) Host(ctx context.Context, repo string) (host string, known bool, why string) {
	getenv := h.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	host, known = RepoHost(repo, getenv)
	scheme, rest, _ := strings.Cut(repo, ":")
	switch {
	case !isURL(repo):
		return host, known, ""
	case scheme == "sftp" && known:
		user, port, ok := sshUserPort(rest)
		if !ok {
			return "", false, "an sftp repository's user and port must be plain (letters, digits, . _ -; a number)" + declareHint
		}
		return h.sshHost(ctx, host, user, port)
	case scheme == "rclone":
		name, _, _ := strings.Cut(rest, ":")
		if d := h.Declared[name]; d != "" && name != "" {
			return d, true, ""
		}
		if name == "" {
			return "", false, "an rclone remote given on the spot names no host rclone's config holds" + declareHint
		}
		return h.rcloneHost(ctx, name)
	case !known:
		return "", false, "its host can't be told from the repository" + declareHint
	}
	return host, known, ""
}

// sshUser is a user name a node passes to ssh.
var sshUser = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)

// sshUserPort are the user and the port of an sftp repository, rest being
// what follows "sftp:": what restic gives its ssh (-l, -p), never a
// password. ok is false when either is there but isn't plain (sshUser, a
// port number).
func sshUserPort(rest string) (user, port string, ok bool) {
	if strings.HasPrefix(rest, "//") {
		u, err := url.Parse("sftp:" + rest)
		if err != nil {
			return "", "", false
		}
		if u.User != nil {
			user = u.User.Username()
		}
		port = u.Port()
	} else {
		hp, _, found := strings.Cut(rest, ":/")
		if !found {
			hp, _, _ = strings.Cut(rest, ":")
		}
		if i := strings.LastIndex(hp, "@"); i >= 0 {
			user = hp[:i]
		}
	}
	if user != "" && !sshUser.MatchString(user) {
		return "", "", false
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", "", false
		}
	}
	return user, port, true
}

// sshHost is the host ssh connects to for the sftp host alias, by its
// config (ssh -G), asked with the repository's user and port as restic's
// ssh is run with them, so that a Match block of the config resolves alike.
// A URL's host (sftp://) goes through ssh's config too.
func (h RepoHosts) sshHost(ctx context.Context, alias, user, port string) (string, bool, string) {
	if strings.HasPrefix(alias, "-") {
		return "", false, "an sftp host may not begin with -" + declareHint
	}
	if d := h.Declared[alias]; d != "" {
		return d, true, ""
	}
	if h.Output == nil {
		return "", false, "ssh can't be asked here where the sftp host " + alias + " goes" + declareHint
	}
	args := []string{"-G"}
	if user != "" {
		args = append(args, "-l", user)
	}
	if port != "" {
		args = append(args, "-p", port)
	}
	out, err := h.Output(ctx, "ssh", append(args, "--", alias)...)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		// The alias's own name is never taken for the host: ssh's config
		// may send it elsewhere.
		return "", false, "ssh -G took too long to say where the sftp host " + alias + " goes" + declareHint
	case errors.Is(err, exec.ErrNotFound):
		return "", false, "there is no ssh on this node to say where the sftp host " + alias + " goes" + declareHint
	case err != nil:
		return "", false, "ssh -G could not say where the sftp host " + alias + " goes" + declareHint
	}
	host := alias
	for line := range strings.Lines(string(out)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "hostname":
			if v != "" {
				host = v
			}
		case "proxycommand":
			if v != "" && v != "none" {
				return "", false, "the sftp host " + alias + " is reached through a ProxyCommand of ssh's config" + declareHint
			}
		case "proxyjump":
			if v != "" && v != "none" {
				return "", false, "the sftp host " + alias + " is reached through a ProxyJump of ssh's config" + declareHint
			}
		}
	}
	return host, true, ""
}

// rcloneHost is the host the rclone remote name reaches, by rclone's
// config, through at most a few remotes that wrap another.
func (h RepoHosts) rcloneHost(ctx context.Context, name string) (string, bool, string) {
	if h.Output == nil {
		return "", false, "the rclone remote " + name + " can't be read from rclone's config here" + declareHint
	}
	out, err := h.Output(ctx, "rclone", "config", "dump")
	var remotes map[string]map[string]string
	if err == nil {
		err = json.Unmarshal(out, &remotes)
	}
	if err != nil {
		return "", false, "rclone's config can't be read" + declareHint
	}
	for range 5 {
		if d := h.Declared[name]; d != "" {
			return d, true, ""
		}
		r, ok := remotes[name]
		if !ok {
			return "", false, "the rclone remote " + name + " is not in rclone's config" + declareHint
		}
		typ := r["type"]
		switch typ {
		case "local":
			return "", true, ""
		case "sftp", "ftp", "smb":
			if r["host"] != "" {
				return r["host"], true, ""
			}
		case "webdav", "http":
			if u, ok := urlHost(r["url"]); ok {
				return u, true, ""
			}
		case "s3":
			if e := r["endpoint"]; e != "" {
				if strings.Contains(e, "://") {
					if u, ok := urlHost(e); ok {
						return u, true, ""
					}
				} else {
					hp, _, _ := strings.Cut(e, "/")
					if hh, _, err := net.SplitHostPort(hp); err == nil {
						hp = hh
					}
					if hp != "" {
						return hp, true, ""
					}
				}
			}
			return "", false, "the rclone remote " + name + " (s3) names no endpoint" + declareHint
		case "swift":
			if u, ok := urlHost(r["auth"]); ok {
				return u, true, ""
			}
		case "b2":
			return "api.backblazeb2.com", true, ""
		}
		if rcloneWraps[typ] {
			next, _, hasColon := strings.Cut(r["remote"], ":")
			if !hasColon {
				return "", true, "" // a local path
			}
			if next == "" || next == name {
				return "", false, "the rclone remote " + name + " wraps a remote that can't be followed" + declareHint
			}
			name = next
			continue
		}
		return "", false, "the host of the rclone remote " + name + " (" + safeWord(typ) + ") can't be told from rclone's config" + declareHint
	}
	return "", false, "the rclone remote " + name + " wraps too many remotes to follow" + declareHint
}

// safeWord is s if it is a plain word of at most 32 letters, digits or
// dashes, else "another type": what a refusal says of a tool's config.
func safeWord(s string) string {
	if s == "" || len(s) > 32 {
		return "another type"
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "another type"
		}
	}
	return s
}
