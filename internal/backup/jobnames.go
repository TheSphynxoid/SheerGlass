package backup

import (
	"fmt"
	"regexp"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// plainName is what a job's names may be on the node: they reach restic's,
// rsync's and the container's tools' arguments, restic's tags and file names,
// so none begins with - (an option), and none holds a separator of a path, a
// tag list or a key (/ , =), a space or anything else.
var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// checkJobNames refuses a job whose organisation, app, resource, container,
// user or database is not a plain name (an empty organisation is a job of
// before organisations; an empty user, database or container is one the job's
// kind has none of).
func checkJobNames(j model.BackupJob) error {
	for _, f := range []struct {
		what, v  string
		optional bool
	}{
		{"organisation", j.Org, true},
		{"app", j.App, false},
		{"resource", j.Resource, false},
		{"container", j.Container, true},
		{"user", j.User, true},
		{"database", j.Database, true},
	} {
		if f.v == "" && f.optional {
			continue
		}
		if !plainName.MatchString(f.v) {
			return fmt.Errorf("its %s is not a plain name (letters, digits, _ . -, not beginning with -)", f.what)
		}
	}
	return nil
}
