package settings

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// RepoPasswordMask stands for the password of a backup target repository
// URL (rest:https://user:<password>@host/) wherever the URL is shown: the
// settings views, the UI and the audit log. The stored value keeps the
// password.
const RepoPasswordMask = "••••••••"

// repoPassword returns the start and end of the password in repo's URL
// userinfo (scheme://user:password@host...), or ok false when it has none.
func repoPassword(repo string) (start, end int, ok bool) {
	i := strings.Index(repo, "://")
	if i < 0 {
		return 0, 0, false
	}
	auth := repo[i+3:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	at := strings.LastIndex(auth, "@")
	if at < 0 {
		return 0, 0, false
	}
	colon := strings.Index(auth[:at], ":")
	if colon < 0 {
		return 0, 0, false
	}
	return i + 3 + colon + 1, i + 3 + at, true
}

// MaskRepo returns repo with every credential it carries replaced by
// RepoPasswordMask; a repo without one is returned as it is. Masked are:
//   - the password of a URL's userinfo, and the values of its query and its
//     fragment (rest:https://user:<password>@host/?token=<value>);
//   - the password in an sftp repository's user part (sftp:user:<p>@host:/x);
//   - the value of every option of an rclone connection string but those
//     that only say where it goes (rcloneShown): pass, key, token, secret,
//     key_pem and any other, quoted or not; a url option's own credentials.
//
// Where the repository goes (its host, user, path, an rclone remote's name)
// stays readable.
//
// A URL read leniently (validStoredTargets) whose password holds /, ? or #
// as they are has its userinfo past the authority, and one with an @
// before its /, ? or # (u:p@ss/x@host) splits it at that @: either way the
// password is masked whole, up to the last @ before the host. A password
// of digits and then a / reads as a port and a path would (u:2024/x@host,
// host:8000/a@b): the text can't tell them apart, so that part is masked
// whichever it is. A save refuses those forms, and a password with an @
// after the host (validTargets, unclearRepoURL), so only a value stored
// before is shown so.
func MaskRepo(repo string) string {
	switch scheme, rest, _ := strings.Cut(repo, ":"); {
	case scheme == "rclone":
		return "rclone:" + maskRclone(rest)
	case scheme == "sftp" && !strings.HasPrefix(rest, "//"):
		return "sftp:" + maskSFTPUser(rest)
	}
	return maskURL(repo)
}

// maskURL is repo with its URL's password, query values and fragment
// masked; repo as it is when it has no ://.
func maskURL(repo string) string {
	s, e, ok := loosePassword(repo)
	if !ok {
		s, e, ok = repoPassword(repo)
	}
	if ok {
		repo = repo[:s] + RepoPasswordMask + repo[e:]
	}
	return maskQuery(repo)
}

// maskQuery masks, in repo's URL (after ://, its password masked already),
// each value of its query (a part without = whole) and its fragment.
func maskQuery(repo string) string {
	i := strings.Index(repo, "://")
	if i < 0 {
		return repo
	}
	q := strings.IndexAny(repo[i:], "?#")
	if q < 0 {
		return repo
	}
	q += i
	head, tail := repo[:q], repo[q:]
	query, frag, hasFrag := strings.Cut(tail, "#")
	var b strings.Builder
	b.WriteString(head)
	if strings.HasPrefix(query, "?") {
		b.WriteByte('?')
		for n, part := range strings.Split(query[1:], "&") {
			if n > 0 {
				b.WriteByte('&')
			}
			k, v, eq := strings.Cut(part, "=")
			switch {
			case eq && v != "":
				b.WriteString(k + "=" + RepoPasswordMask)
			case !eq && part != "":
				b.WriteString(RepoPasswordMask)
			default:
				b.WriteString(part)
			}
		}
	}
	if hasFrag {
		b.WriteByte('#')
		if frag != "" {
			b.WriteString(RepoPasswordMask)
		}
	}
	return b.String()
}

// maskSFTPUser masks a password in the user part of an sftp repository
// (rest is what follows sftp:): user:<password>@host:/path.
func maskSFTPUser(rest string) string {
	hp, _, _ := strings.Cut(rest, ":/")
	at := strings.LastIndex(hp, "@")
	if at < 0 {
		return rest
	}
	c := strings.Index(hp[:at], ":")
	if c < 0 {
		return rest
	}
	return rest[:c+1] + RepoPasswordMask + rest[at:]
}

// rcloneShown are the options of an rclone connection string whose values
// are shown: they say where it goes and hold no credential. A url option
// is shown with its own credentials masked (maskURL). Every other option's
// value is masked, whatever the backend.
var rcloneShown = map[string]bool{"host": true, "user": true, "port": true, "provider": true, "region": true, "endpoint": true, "type": true}

// maskRclone is rest, what follows rclone: in a repository (a remote's name
// or :backend, then ,option=value pairs, then : and the path), with the
// options' values masked but those of rcloneShown. A value may be quoted
// with " or ' (a quote doubled inside it); one whose quote is not closed
// runs to the end and is masked whole.
func maskRclone(rest string) string {
	var b strings.Builder
	i := 0
	if strings.HasPrefix(rest, ":") {
		b.WriteByte(':')
		i = 1
	}
	j := i
	for j < len(rest) && rest[j] != ',' && rest[j] != ':' {
		j++
	}
	b.WriteString(rest[i:j])
	i = j
	for i < len(rest) && rest[i] == ',' {
		b.WriteByte(',')
		i++
		j = i
		for j < len(rest) && rest[j] != '=' && rest[j] != ',' && rest[j] != ':' {
			j++
		}
		key := rest[i:j]
		b.WriteString(key)
		i = j
		if i >= len(rest) || rest[i] != '=' {
			continue // an option without a value (true)
		}
		b.WriteByte('=')
		i++
		start := i
		if i < len(rest) && (rest[i] == '"' || rest[i] == '\'') {
			quote := rest[i]
			for i++; i < len(rest); i++ {
				if rest[i] != quote {
					continue
				}
				if i+1 < len(rest) && rest[i+1] == quote {
					i++
					continue
				}
				i++
				break
			}
		} else {
			for i < len(rest) && rest[i] != ',' && rest[i] != ':' {
				i++
			}
		}
		b.WriteString(maskRcloneValue(key, rest[start:i]))
	}
	b.WriteString(rest[i:])
	return b.String()
}

// maskRcloneValue is the value v of the rclone option key as it is shown.
func maskRcloneValue(key, v string) string {
	k := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	switch {
	case v == "":
		return v
	case rcloneShown[k]:
		return v
	case k == "url":
		if n := len(v); n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n-1] == v[0] {
			return v[:1] + maskURL(v[1:n-1]) + v[n-1:]
		}
		if v[0] == '"' || v[0] == '\'' {
			return RepoPasswordMask
		}
		return maskURL(v)
	}
	return RepoPasswordMask
}

// loosePassword returns the start and end of the password in repo's URL
// when it holds /, ? or # as they are (unencodedPassword) or an @ follows
// the first of those: from the userinfo's first : (before its first @) up
// to the last @. ok false for none, or for a URL without either.
func loosePassword(repo string) (start, end int, ok bool) {
	i := strings.Index(repo, "://")
	if i < 0 {
		return 0, 0, false
	}
	rest := repo[i+3:]
	cut := strings.IndexAny(rest, "/?#")
	if cut < 0 || (!unencodedPassword(repo) && !strings.Contains(rest[cut:], "@")) {
		return 0, 0, false
	}
	first := strings.Index(rest, "@")
	colon := strings.Index(rest[:cut], ":")
	if colon < 0 || first < 0 || colon > first {
		return 0, 0, false
	}
	last := strings.LastIndex(rest, "@")
	return i + 3 + colon + 1, i + 3 + last, true
}

// Mask returns the value v of setting key as it may be shown: the backup
// targets with each repository password masked (MaskRepo). Any other
// setting, a value without a password, and a value that is not a list of
// targets are returned as they are.
func Mask(key string, v json.RawMessage) json.RawMessage {
	if key != "backup.targets" || len(v) == 0 {
		return v
	}
	ts, ok := decodeTargets(v)
	if !ok {
		return v
	}
	changed := false
	for _, t := range ts {
		if r, ok := t["repo"].(string); ok {
			if m := MaskRepo(r); m != r {
				t["repo"], changed = m, true
			}
		}
	}
	if !changed {
		return v
	}
	b, err := json.Marshal(ts)
	if err != nil {
		return v
	}
	return b
}

// decodeTargets decodes v as a list of JSON objects, numbers kept as
// written.
func decodeTargets(v json.RawMessage) ([]map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	var ts []map[string]any
	if dec.Decode(&ts) != nil {
		return nil, false
	}
	return ts, true
}

// unmaskTargets restores the passwords a save of backup.targets (v) sent
// back masked, as the settings views show them: a repo that holds
// RepoPasswordMask takes the stored repo (stored, the current value) of
// the target with the same name when that repo masks to it. A masked repo
// with no such stored target is refused: the mask is never stored. The repos
// are read decoded, as every check after this reads them: a mask written in
// JSON's escapes (\u2022) is the mask.
func unmaskTargets(v, stored json.RawMessage) (json.RawMessage, error) {
	ts, ok := decodeTargets(v)
	if !ok {
		return v, nil // the validators name the bad shape
	}
	if !slices.ContainsFunc(ts, func(t map[string]any) bool {
		repo, _ := t["repo"].(string)
		return strings.Contains(repo, RepoPasswordMask)
	}) {
		return v, nil
	}
	repos := map[string]string{}
	if old, ok := decodeTargets(stored); ok {
		for _, t := range old {
			name, _ := t["name"].(string)
			repo, _ := t["repo"].(string)
			repos[name] = repo
		}
	}
	for _, t := range ts {
		repo, _ := t["repo"].(string)
		if !strings.Contains(repo, RepoPasswordMask) {
			continue
		}
		name, _ := t["name"].(string)
		old, ok := repos[name]
		if !ok || MaskRepo(old) != repo {
			return nil, fmt.Errorf("backup.targets: target %q: its repo holds the masked password %s; type the password itself",
				name, RepoPasswordMask)
		}
		t["repo"] = old
	}
	b, err := json.Marshal(ts)
	if err != nil {
		return nil, err
	}
	return b, nil
}
