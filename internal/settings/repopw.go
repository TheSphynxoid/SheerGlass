package settings

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A backup target's repository URL may carry a password in its userinfo
// (rest:https://user:password@host/). It is not kept in the settings row: the
// row holds the URL without it and repo_password_secret, the name of a vault
// secret of PlatformApp that holds it (RepoPasswordPrefix and 16 hex digits).
// Reading the row puts the very bytes back in place, so everything that uses
// the settings (the nodes' assignments above all) gets the identical URL.

// RepoPasswordPrefix starts the vault name of a repository URL's password.
// Such a name is set only through backup.targets, never on a secrets route.
const RepoPasswordPrefix = "REPO_PW_"

// repoPasswordField is the stored target's field that names the secret.
const repoPasswordField = "repo_password_secret"

// SplitRepo takes the password out of repo's URL userinfo: without is repo
// with ":password" removed, and JoinRepo(without, password) is repo, byte for
// byte. ok is false for a repo with no password (none, or an empty one), or
// one whose URL can't be put back exactly: it is then kept as it is.
func SplitRepo(repo string) (without, password string, ok bool) {
	s, e, found := repoPassword(repo)
	if !found || s == e {
		return repo, "", false
	}
	without, password = repo[:s-1]+repo[e:], repo[s:e]
	if JoinRepo(without, password) != repo {
		return repo, "", false
	}
	return without, password, true
}

// JoinRepo puts password back into the userinfo of without, which SplitRepo
// made. An empty password, or a URL without userinfo, gives without.
func JoinRepo(without, password string) string {
	if password == "" {
		return without
	}
	i := strings.Index(without, "://")
	if i < 0 {
		return without
	}
	auth := without[i+3:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	at := strings.LastIndex(auth, "@")
	if at < 0 {
		return without
	}
	p := i + 3 + at
	return without[:p] + ":" + password + without[p:]
}

// IsRepoPasswordName reports whether name is the vault name of a repository
// URL's password.
func IsRepoPasswordName(name string) bool { return strings.HasPrefix(name, RepoPasswordPrefix) }

func newRepoPasswordName() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return RepoPasswordPrefix + strings.ToUpper(hex.EncodeToString(b)), nil
}

// joinTargets puts each stored target's password back into its repo, from
// the vault, and drops repo_password_secret: the value as it was saved.
func joinTargets(ctx context.Context, sc *store.Scoped, v *secrets.Vault, stored []byte) ([]byte, error) {
	if !strings.Contains(string(stored), repoPasswordField) {
		return stored, nil
	}
	ts, ok := decodeTargets(stored)
	if !ok {
		return stored, nil
	}
	for _, t := range ts {
		name, _ := t[repoPasswordField].(string)
		if name == "" {
			continue
		}
		pw, err := v.Resolve(ctx, sc, PlatformApp, name)
		if err != nil {
			tn, _ := t["name"].(string)
			return nil, fmt.Errorf("backup.targets: the password of target %q's repo (%s): %w", tn, name, err)
		}
		repo, _ := t["repo"].(string)
		t["repo"] = JoinRepo(repo, pw)
		delete(t, repoPasswordField)
	}
	return json.Marshal(ts)
}

// splitTargets is what is stored for the saved value v of backup.targets:
// each repo's password goes into the vault, under the name the same target
// had (oldStored, the row as stored), or a new one. Secrets no target names
// any more are deleted. It runs in the save's transaction (sc).
func splitTargets(ctx context.Context, sc *store.Scoped, v *secrets.Vault, actor string, value, oldStored []byte) ([]byte, error) {
	had := storedNames(oldStored)
	keep := map[string]bool{}
	var out []byte
	if value != nil {
		ts, ok := decodeTargets(value)
		if !ok {
			return nil, errors.New("backup.targets: not a list of targets")
		}
		for _, t := range ts {
			if _, set := t[repoPasswordField]; set {
				return nil, invalid(fmt.Errorf("backup.targets: %s is SheerGlass's own; give the password in the repo", repoPasswordField))
			}
			repo, _ := t["repo"].(string)
			without, pw, ok := SplitRepo(repo)
			if !ok {
				continue
			}
			tn, _ := t["name"].(string)
			name := had[tn]
			if name == "" {
				var err error
				if name, err = newRepoPasswordName(); err != nil {
					return nil, err
				}
			}
			cur, err := v.Resolve(ctx, sc, PlatformApp, name)
			if err != nil || cur != pw {
				if err := v.Set(ctx, sc, PlatformApp, name, pw, actor); err != nil {
					return nil, fmt.Errorf("backup.targets: keep the password of target %q's repo: %w", tn, err)
				}
			}
			t["repo"], t[repoPasswordField] = without, name
			keep[name] = true
		}
		var err error
		if out, err = json.Marshal(ts); err != nil {
			return nil, err
		}
	}
	for _, name := range had {
		if !keep[name] {
			if _, err := v.Delete(ctx, sc, PlatformApp, name, actor); err != nil {
				return nil, fmt.Errorf("backup.targets: delete the password %s that no target uses: %w", name, err)
			}
		}
	}
	return out, nil
}

// storedNames is, by target name, the secret each stored target names.
func storedNames(stored []byte) map[string]string {
	out := map[string]string{}
	ts, ok := decodeTargets(stored)
	if !ok {
		return out
	}
	for _, t := range ts {
		tn, _ := t["name"].(string)
		if name, _ := t[repoPasswordField].(string); name != "" && IsRepoPasswordName(name) {
			out[tn] = name
		}
	}
	return out
}

// MoveRepoPasswords moves the passwords that the handle's organisation's
// stored backup.targets still holds in their repos (a database of before
// v0.20.0) into the vault, in one transaction. The settings read the same
// before and after. Run again, it finds nothing and changes nothing.
func (s *Store) MoveRepoPasswords(ctx context.Context, sc *store.Scoped) (moved bool, err error) {
	defer s.lock(sc.Org())()
	err = sc.Tx(ctx, func(in *store.Scoped) error {
		rows, err := readRows(ctx, in, s.vault)
		if err != nil {
			return err
		}
		r, ok := rows["backup.targets"]
		if !ok || r.Err != nil {
			return nil // a damaged row waits for a save
		}
		ts, ok := decodeTargets(r.stored)
		if !ok {
			return nil
		}
		for _, t := range ts {
			repo, _ := t["repo"].(string)
			if _, _, ok := SplitRepo(repo); ok {
				moved = true
			}
		}
		if !moved {
			return nil
		}
		value, err := splitTargets(ctx, in, s.vault, "sheerglass", r.Value, r.stored)
		if err != nil {
			return err
		}
		if moveHook != nil {
			if err := moveHook(); err != nil {
				return err
			}
		}
		return putRow(ctx, in, "backup.targets", string(value), r.UpdatedAt.UnixNano(), r.UpdatedBy)
	})
	return moved, err
}

// moveHook, when set (tests), runs between the vault's writes and the row's
// in MoveRepoPasswords, and fails it with its error.
var moveHook func() error

// unencodedPassword reports whether repo's URL has userinfo whose password
// holds '/', '?' or '#' as they are: the URL's authority would end there, and
// the password would be taken for the path.
func unencodedPassword(repo string) bool {
	i := strings.Index(repo, "://")
	if i < 0 {
		return false
	}
	rest := repo[i+3:]
	at := strings.Index(rest, "@")
	if at < 0 {
		return false
	}
	user := rest[:at]
	colon := strings.Index(user, ":")
	if colon < 0 || strings.ContainsAny(user[:colon], "/?#") {
		return false
	}
	return strings.ContainsAny(user[colon+1:], "/?#")
}
