package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
)

// DefaultImportTimeout is how long resource import follows an import: a
// multi-GB copy or restore takes a while.
const DefaultImportTimeout = 2 * time.Hour

func (c *CLI) resource(ctx context.Context, args []string) error {
	if len(args) > 1 && args[0] == "import" {
		switch args[1] {
		case backup.ImportPostgres, backup.ImportVolume:
			return c.resourceImport(ctx, args[1], args[2:])
		}
	}
	return errors.New("usage: sheerglass resource import postgres|volume <app>/<resource> ...")
}

// resourceImport asks the node holding a resource to import into it from
// a hand-run deployment, and follows the import until the node reports
// it verified (exit 0) or failed. The source is only read.
func (c *CLI) resourceImport(ctx context.Context, kind string, args []string) error {
	usage := "resource import postgres <app>/<db> --from-container <name> --database <name> --user <user> [--replace] [--no-wait] [--timeout 2h]"
	if kind == backup.ImportVolume {
		usage = "resource import volume <app>/<volume> --from-path <dir> [--replace] [--no-wait] [--timeout 2h]"
	}
	f := c.newFlags("resource import "+kind, usage)
	im := api.ImportRequest{Kind: kind}
	if kind == backup.ImportPostgres {
		f.StringVar(&im.FromContainer, "from-container", "", "the source container (one SheerGlass does not manage); only read")
		f.StringVar(&im.Database, "database", "", "the source database")
		f.StringVar(&im.User, "user", "", "the source database user")
		f.BoolVar(&im.Replace, "replace", false, "restore over the tables the managed database already has (pg_restore --clean)")
	} else {
		f.StringVar(&im.FromPath, "from-path", "", "the source directory on the node (absolute); only read")
		f.BoolVar(&im.Replace, "replace", false, "delete volume files the source does not have (rsync --delete, in the volume only)")
	}
	noWait := f.Bool("no-wait", false, "do not follow the import")
	timeout := f.Duration("timeout", DefaultImportTimeout, "how long to follow the import")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	app, resource, ok := strings.Cut(pos[0], "/")
	if !ok || app == "" || resource == "" || strings.Contains(resource, "/") {
		return fmt.Errorf("%q: want <app>/<resource>", pos[0])
	}
	if err := im.Validate(); err != nil {
		return fmt.Errorf("%w; usage: sheerglass %s", err, usage)
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	id, err := cl.Import(ctx, app, resource, im)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "import %s into %s queued (from %s)\n", id, pos[0], importSource(im))
	if *noWait {
		return nil
	}
	return c.await(ctx, *timeout,
		func() error {
			return fmt.Errorf("import %s timed out after %s, still pending; see sheerglass audit", id, *timeout)
		},
		func(ctx context.Context) (bool, error) {
			st, err := cl.ImportStatus(ctx, id)
			if err != nil {
				return false, err
			}
			switch st.State {
			case api.ImportDone:
				fmt.Fprintf(c.Stdout, "import %s into %s done: %s\n", id, pos[0], importSummary(st.Result))
				return true, nil
			case api.ImportFailed:
				return false, fmt.Errorf("import %s into %s failed: %s", id, pos[0], st.Error)
			}
			return false, nil
		})
}

func importSource(im api.ImportRequest) string {
	if im.Kind == backup.ImportVolume {
		return im.FromPath
	}
	return "database " + im.Database + " in container " + im.FromContainer
}

// importSummary says what a verified import compared.
func importSummary(r *api.ImportResult) string {
	switch {
	case r == nil:
		return "verified"
	case r.Kind == backup.ImportVolume:
		return fmt.Sprintf("%d files, %s; file count and size match the source", r.Files, volume.Human(r.Bytes))
	}
	return fmt.Sprintf("%d tables, %d rows; every table's row count matches the source", r.Tables, r.Rows)
}
