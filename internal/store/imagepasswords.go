package store

import (
	"context"
	"encoding/json"
	"strings"
)

// takeImagePasswords removes a user name and password from the image
// references of every deployment (deployments.images, in the clear): one
// stored before v0.18.0's rule, which refuses them now. Docker can't pull such
// a reference, so nothing that ran used it. The scrub does this before it
// writes the file anew, so that nothing of it is left on the disk.
func (s *Store) takeImagePasswords(ctx context.Context) error {
	rows, err := s.q.QueryContext(ctx, `SELECT rowid, images FROM deployments WHERE instr(images, '@') > 0`)
	if err != nil {
		return err
	}
	type fix struct {
		rowid  int64
		images string
	}
	var fixes []fix
	for rows.Next() {
		var f fix
		var raw string
		if err := rows.Scan(&f.rowid, &raw); err != nil {
			rows.Close()
			return err
		}
		var images map[string]string
		if json.Unmarshal([]byte(raw), &images) != nil {
			continue // not a map of references: left as it is
		}
		changed := false
		for k, ref := range images {
			if plain := withoutUserinfo(ref); plain != ref {
				images[k], changed = plain, true
			}
		}
		if changed {
			b, err := json.Marshal(images)
			if err != nil {
				rows.Close()
				return err
			}
			f.images = string(b)
			fixes = append(fixes, f)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range fixes {
		if _, err := s.q.ExecContext(ctx, `UPDATE deployments SET images=? WHERE rowid=?`, f.images, f.rowid); err != nil {
			return err
		}
	}
	return nil
}

// withoutUserinfo is ref without what stands before an @ that isn't its
// digest's: a user name and a password, which no image reference holds.
func withoutUserinfo(ref string) string {
	at := strings.IndexByte(ref, '@')
	if at < 0 || strings.HasPrefix(ref[at+1:], "sha256:") || strings.HasPrefix(ref[at+1:], "sha512:") || strings.Contains(ref[:at], "/") {
		return ref
	}
	return ref[at+1:]
}
