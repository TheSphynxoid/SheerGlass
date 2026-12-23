package settings

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// MaskRepo returns repo with the password of its URL userinfo replaced by
// RepoPasswordMask; a repo without one is returned as it is.
//
// A URL read leniently (validStoredTargets) whose password holds /, ? or #
// as they are has its userinfo past the authority: the password there is
// masked too, up to the first @. A port followed by a path (host:8000/a@b)
// holds no password and stays as it is.
func MaskRepo(repo string) string {
	s, e, ok := repoPassword(repo)
	if !ok {
		s, e, ok = loosePassword(repo)
	}
	if !ok {
		return repo
	}
	return repo[:s] + RepoPasswordMask + repo[e:]
}

// loosePassword returns the start and end of the password in repo's URL
// when it holds /, ? or # as they are (unencodedPassword), up to the first
// @; ok false for none, and for a port followed by a path.
func loosePassword(repo string) (start, end int, ok bool) {
	if !unencodedPassword(repo) {
		return 0, 0, false
	}
	i := strings.Index(repo, "://") + 3
	at := i + strings.Index(repo[i:], "@")
	colon := i + strings.Index(repo[i:at], ":")
	pw := repo[colon+1 : at]
	if j := strings.IndexAny(pw, "/?#"); j > 0 && strings.Trim(pw[:j], "0123456789") == "" {
		return 0, 0, false // host:port, then a path
	}
	return colon + 1, at, true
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
// back masked, as the settings views show them: a repo whose password is
// RepoPasswordMask takes the stored repo (stored, the current value) of
// the target with the same name when that repo masks to it. A masked repo
// with no such stored target is refused: the mask is never stored.
func unmaskTargets(v, stored json.RawMessage) (json.RawMessage, error) {
	if !bytes.Contains(v, []byte(RepoPasswordMask)) {
		return v, nil
	}
	ts, ok := decodeTargets(v)
	if !ok {
		return v, nil // the validators name the bad shape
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
		s, e, ok := repoPassword(repo)
		if !ok || repo[s:e] != RepoPasswordMask {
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
