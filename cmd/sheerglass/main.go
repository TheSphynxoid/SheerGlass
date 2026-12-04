// Command sheerglass is the SheerGlass command line: deploy, status, env,
// secrets, logs, metrics, audit and backups against sheerglassd.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/TheSphynxoid/sheerglass/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	c := cli.New()
	c.Version = version
	code := c.Run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
