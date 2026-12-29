package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const dbQueryUsage = `db query <app> [resource] [--write] [--timeout 1h] [--detach] -- "SQL"`

// db is `sheerglass db query`: SQL in one of an app's postgres resources,
// run by psql in a run (sheerglass run's machinery) and followed as one.
func (c *CLI) db(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "query" {
		return unknownSub(args, errors.New("usage: sheerglass "+dbQueryUsage))
	}
	f := c.newFlags("db query", dbQueryUsage)
	write := f.Bool("write", false, "let the SQL write, as the database's owner (needs secrets.read and deploy); without it the query is read-only: as the owner for whoever holds secrets.read and deploy, else as the read-only role (db.read)")
	timeout := f.String("timeout", "", "stop the query after this long (default 1h, at most 24h)")
	detach := f.Bool("detach", false, "print the run id and leave it running")
	pos, sql, dashed, err := f.parseRun(args[1:])
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 || !dashed || len(sql) == 0 {
		return f.usageError()
	}
	req := api.DBQueryRequest{SQL: strings.Join(sql, " "), Write: *write, Timeout: *timeout}
	if len(pos) == 2 {
		req.Resource = pos[1]
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	app := pos[0]
	return c.startAndFollow(ctx, app, *detach, func(ctx context.Context, cl *api.Client) (api.RunInfo, error) {
		return cl.DBQuery(ctx, app, req)
	}, cl)
}
