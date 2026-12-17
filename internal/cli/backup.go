package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func (c *CLI) backup(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return c.backupList(ctx, args[1:])
		case "run":
			return c.backupRun(ctx, args[1:], false)
		case "check":
			return c.backupRun(ctx, args[1:], true)
		case "restore":
			return c.backupRestore(ctx, args[1:])
		case "secret":
			return c.secretScoped(ctx, "backup secret", args[1:], (*api.Client).SetBackupSecret, (*api.Client).PlanDeleteBackupSecret, (*api.Client).DeleteBackupSecret)
		}
	}
	return unknownSub(args, errors.New("usage: sheerglass backup list|run|check|restore|secret set"))
}

// backupList prints every resource's backup state.
func (c *CLI) backupList(ctx context.Context, args []string) error {
	f := c.newFlags("backup list", "backup list [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	bs, err := cl.Backups(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, bs)
	}
	return printBackups(c.Stdout, bs, true)
}

// backupRun asks for a backup (or, with check, a check) of one resource
// now; the node holding it picks the request up.
func (c *CLI) backupRun(ctx context.Context, args []string, check bool) error {
	usage := "backup run <app>/<resource>"
	if check {
		usage = "backup check [--full] <app>/<resource>"
	}
	f := c.newFlags("backup", usage)
	var full *bool
	if check {
		full = f.Bool("full", false, "verify every file (volumes) or restore into a scratch database (postgres)")
	}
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
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	kind := "backup"
	var id string
	if check {
		kind = "check"
		id, err = cl.CheckBackup(ctx, app, resource, *full)
	} else {
		id, err = cl.RunBackup(ctx, app, resource)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "%s of %s queued (request %s); see sheerglass backup list\n", kind, pos[0], id)
	return nil
}
