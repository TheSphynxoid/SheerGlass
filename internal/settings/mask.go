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
// as they are has its userinfo past the authority, and one with an @
// before its /, ? or # (u:p@ss/x@host) splits it at that @: either way the
// password is masked whole, up to the last @ before the host. A password
// of digits and then a / reads as a port and a path would (u:2024/x@host,
// host:8000/a@b): the text can't tell them apart, so that part is masked
// whichever it is. A save refuses those forms, and a password with an @
// after the host (validTargets, unclearRepoURL), so only a value stored
// before is shown so.
func MaskRepo(repo string) string {
	s, e, ok := loosePassword(repo)
	if !ok {
		s, e, ok = repoPassword(repo)
	}
	if !ok {
		return repo
	}
	return repo[:s] + RepoPasswordMask + repo[e:]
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
