package cli

import (
	"bufio"
	"context"
	"fmt"
	"regexp"
	"strings"
)

// backupNameRe is a backup directory's name on the box (UTC time).
var backupNameRe = regexp.MustCompile(`^\d{8}T\d{6}Z$`)

// rollback puts back, on a box, the release an earlier upgrade replaced:
// `sudo sheerglassd rollback` there, which restores the database snapshot
// and the previous binaries. It shows what it would do and asks first,
// unless --yes.
func (c *CLI) rollback(ctx context.Context, args []string) error {
	f := c.newFlags("rollback", "rollback --ssh <user@host> [--server-only|--agent-only] [--backup <UTC time>] [--accept-open] [--yes]")
	target := f.String("ssh", "", "the box, as for ssh: user@host")
	backup := f.String("backup", "", "the backup to roll back to, by its name in /root/sheerglass-backups (default: the newest upgrade with something to roll back)")
	yes := f.Bool("yes", false, "roll back without asking")
	serverOnly := f.Bool("server-only", false, "roll back only sheerglassd (and its database)")
	agentOnly := f.Bool("agent-only", false, "roll back only the agent")
	acceptOpen := f.Bool("accept-open", false, "roll back even when that serves to everybody what an access list closes now, or when that can't be told")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *target == "" || (*serverOnly && *agentOnly) {
		return f.usageError()
	}
	if !sshTargetRe.MatchString(*target) {
		return fmt.Errorf("--ssh %q: want user@host", *target)
	}
	if *backup != "" && !backupNameRe.MatchString(*backup) {
		return fmt.Errorf("--backup %q: want a backup's name, like 20261203T150241Z", *backup)
	}
	askPass, err := c.sudoMode(ctx, *target, "rollback")
	if err != nil {
		return err
	}
	cmd := "/usr/local/bin/sheerglassd rollback"
	if *backup != "" {
		cmd += " --backup /root/sheerglass-backups/" + *backup
	}
	if *serverOnly {
		cmd += " --server-only"
	}
	if *agentOnly {
		cmd += " --agent-only"
	}
	if *acceptOpen {
		cmd += " --accept-open"
	}
	if !*yes {
		// Show what it would do (nothing changes without --yes), then ask.
		if err := c.runRemote(ctx, *target, askPass, sudoPrefix(askPass, "rollback")+" "+cmd); err != nil {
			return fmt.Errorf("on %s: %w", *target, err)
		}
		if !stdinIsTerminal(c.Stdin) {
			return fmt.Errorf("pass --yes to roll back")
		}
		fmt.Fprint(c.Stdout, "Containers that changed since the upgrade are made again at the next deploy on their node.\nRoll back? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return fmt.Errorf("not rolled back")
		}
	}
	if err := c.runRemote(ctx, *target, askPass, inUnit(sudoPrefix(askPass, "rollback"))+" "+cmd+" --yes"); err != nil {
		return fmt.Errorf("the rollback on %s did not complete (its output is above): %w", *target, err)
	}
	return nil
}
