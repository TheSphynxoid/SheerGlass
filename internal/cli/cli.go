// Package cli is the sheerglass command line. It talks to sheerglassd with
// the owner token and builds images with docker buildx. Its output and
// errors never carry secret values; only `secret reveal` and `secret export` print them.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

const usage = `usage: sheerglass <command> [flags] [args]

commands:
  login [--org slug] [--confirm] [--pin sha256:...]
                                 (sign in with your account, password and authenticator code; writes a 12-hour token)
  login --agent [--org slug] [--scope S ...] [--app A ...]
                                 (for an agent: prints a code for the person to approve in the browser; the token renews itself; --app limits it to those apps)
  org use <slug>                 (move your sign-in to another of your organisations)
  account rotate-totp            (replace your authenticator: asks for your password and a current code, shows the new one)
  account password [--stdin] [--keep-grants]
                                 (change your password: asks for it, a current code and the new one; ends your other sign-ins and your agents' access)
  account email [--json]         (your email address, where notifications reach you once it is verified)
  account email set <address>    (asks for a current authenticator code, then mails the address a 6-digit code; "" removes it)
  account email verify <code>    (verify the address with the mailed code)
  accept-invite <code> [--pin sha256:...]
                                 (create your account from an invite and set up its authenticator; signed in, join the invite's organisation with your account)
  deploy [--dir .] [--image service=ref ...] [--new-app] [--no-wait] [--timeout 10m]
                                 (--new-app makes a second app under another's former name, and is refused if there is an app of that name)
  redeploy <app> [--deployment <id>] [--dry-run] [--no-wait] [--timeout 10m]
  apps [--json]
  apps rename <app> <new> [--yes] [--update-spec]
                                 (rename an app in this organisation; nothing restarts; its data keeps its name; --update-spec changes the name in ./sheerglass.yaml too)
  apps remove <app> [--yes]      (remove an app that was never deployed, with its secrets; shows what goes with it first)
  apps move <app> --to <org> [--name N] [--yes] [--json]
                                 (operators who own both: move an app and its records to another organisation; nothing restarts)
  app <app> [--json]
  status [--json]
  ps [--app A] [--node N] [--json]
  ps --all-orgs [--app A] [--node N] [--json]
                                 (every organisation's containers; operators only)
  env <app> [--json]
  env set <app> <service>.<NAME>=<value>
  env reset <app> <service>.<NAME>
  env confirm <app> <service>.<NAME>... [--yes]
  domain set <app> <service> <host> [--yes] [--no-wait]
                                 (override an exposed service's domain and redeploy its current images)
  domain reset <app> <service> [--yes] [--no-wait]
                                 (go back to the domain in sheerglass.yaml)
  access show <app> [<service>] [--json]
                                 (who may reach each exposed service: its entries, and whether the list is the file's or the dashboard's)
  access set <app> <service> (--entry <conditions>)... | --everybody [--yes] [--no-wait]
                                 (override who may reach a service and redeploy its current images; an entry is ips=<range>[+<range>...], token=<SECRET>, header=<Header>, tailnet, tailnet_tags=<tag>[+<tag>...])
  access clear <app> <service> [--yes] [--no-wait]
                                 (go back to the list in sheerglass.yaml)
  dns list [--json]              (the DNS records and tunnel routes SheerGlass created)
  dns delete <host> [--yes]      (delete an unused DNS record SheerGlass created)
  zones [--json]                 (the Cloudflare zones the API token sees, and which are managed)
  docs [<topic>] [--offline]     (the docs of the server in use: the operating guide, install, runbooks; --offline: this program's own)
  docs changes [--since vX.Y.Z] [--offline] [--json]
                                 (the server's release and this program's, and what is different since the release you know)
  secret set <app> <NAME> [--new-app]
                                 (the value is read from stdin; --new-app makes the app, and is refused if there is one)
  secret set <app> <NAME> --from <app>/<NAME>
                                 (copy another secret of the organisation: the value never leaves SheerGlass)
  secret fill <app> <NAME>      (an agent asks the person to type the value in the web UI)
  secret list <app> [--json]
  secret reveal <app> <NAME>
  secret export <app>           (every secret of the app as a .env file, on stdout)
  secret delete <app> <NAME> [--yes] [--force]
                                 (for good; shows what still uses it first, and needs --force or the typed name if something does)
  settings list [--json]
  settings get <key> [--json]
  settings set [--dry-run] <key>=<value>... | <secret-key>   (a secret's value is read from stdin)
  settings reset <key>...
  settings explain <key>
  logs <app> [service|resource] [-f] [--since 1h]
  metrics <app> [--json]
  audit [--verify] [--json]
  audit verify [--head FILE] [--accept-restart] [--json]
                                 (check that the audit log is complete and unchanged, and only grew since this computer saw it)
  audit head [--out FILE]        (the newest entry's number and hash, to keep elsewhere and compare with later)
  audit forget [--yes]           (give up this sign-in's remembered head, when the token may no longer read the log)
  recovery-key confirm           (after storing the recovery key off this box)
  join-token [--replace <node>]  (mint a node join token, shown once)
  nodes approve-key <node> <key-id>
                                 (an owner's approval of the key a node re-registered with; until each organisation on it approves, it is sent nothing)
  orgs create <slug> [--name N]  (a new organisation; you become its owner)
  orgs rename [--slug S] [--name N]
  orgs delete [--yes]            (the token's organisation; it must have no apps, deployed or not)
  members [--json]               (ACCOUNT ROLE SCOPE, one line per binding; without org.read, only yours)
  members set <account> <role> [--app A]...
                                 (owner, admin, deployer or viewer, on the organisation or on each app; revokes their tokens and sessions here)
  members unset <account> --app A
                                 (remove their role on one app; not their last access: use members remove)
  members remove <account>
  members leave                  (leave the token's organisation; not its last owner)
  invite [--role R] [--app A]... | invite --platform --reason "..."
                                 (a single-use invite code, shown once; expires in 72 hours)
  invites [--platform] [--json]  (the open invites, never their codes; --platform: the operator invites)
  invites revoke <id> [--platform]
                                 (nobody can accept it afterwards)
  roles [--json]                 (the built-in roles and their permissions)
  tokens [--json]
  tokens create --name N --scope S... [--app A]... [--integration] [--expires D]
                                 (an API token for CI and integrations, shown once; --app limits it to those apps; an AI agent uses login --agent)
  tokens revoke <id>
  grants [--json]                (agent access people approved: yours, or the organisation's for owners and admins)
  grants revoke <id>             (end an agent's access at once)
  notify channels [--json]       (the organisation's notification channels: service and host, never a URL)
  notify channels add <name> --service S
                                 (webhook or a Shoutrrr service; the URL is read from stdin; a webhook's secret is shown once)
  notify channels set <name> [--rename N] [--enable|--disable] [--url]
                                 (--url reads the new URL from stdin)
  notify channels remove <name> [--yes]
  notify channels test <name>    (send a test message; prints the provider's answer)
  notify channels rotate-secret <name>
                                 (a webhook's new signing secret, shown once)
  notify rules [--json]
  notify rules set <name> [--kind K]... [--severity S]... [--app A]... [--role R]... [--channel C]... [--email] [--disable]
                                 (set a rule whole: who hears of which events; no --app is every app)
  notify rules remove <name> [--yes]
  notify mutes [--json]          (your mutes in the organisation; a mute stops email only, never the inbox)
  notify mute [--kind K] [--app A] [--for D]
                                 (stop email of a kind, an app, or both; --for 2h, else until removed)
  notify unmute <id>
  notifications [--unread] [--org S] [--app A] [--kind K] [--severity S] [--json]
                                 (your inbox, newest first, across your organisations; an agent's: its organisation's)
  notifications read <id>... | --all
  platform status [--json]       (operators: what needs attention, every node's disks and state, the totals)
  platform orgs [--json]         (operators: every organisation's names, members and apps; never their content)
  platform nodes [--json]        (operators: every node, its state, disks and apps, and the organisations it is granted to)
  platform nodes show <node> [--json]
                                 (one node: disks, memory, containers, agent, last cleanup, volumes by organisation)
  platform nodes grant <node> <org>
                                 (let an organisation place its apps on a node; a second one needs an upgraded agent)
  platform nodes revoke <node> <org>
                                 (refused while the organisation has apps, runs, imports or backups there)
  platform hosts [--json]        (operators: the hosts in the box's zones assigned to organisations)
  platform hosts assign <host> [--subtree] --to <org>
                                 (let an organisation serve a host, or with --subtree every name under it)
  platform hosts unassign <host> (refused while an app of the organisation serves it)
  platform accounts [--json]     (operators: every account, its TOTP, email, old lock and organisations)
  platform accounts operator <account> on|off --reason "..."
  platform accounts unlock <account> --reason "..."
  platform accounts reset-totp <account> --reason "..."
                                 (a lost device: ends its sessions and tokens; it sets TOTP up again)
  platform secret set <NAME>     (operators: one of the box's own secrets; the value is read from stdin)
  platform secret delete <NAME> [--yes] [--force]
                                 (operators: delete one of the box's own secrets for good)
  platform audit [--action A]    (operators: the platform audit log)
  platform audit verify [--json] (operators: check every audit log and the signing keys)
  platform audit accept --reason "..." [--leave-out-locked] [--without-text]
                                 (operators: accept a break whose cause you know; every later check still names it)
  platform notify channels [--json]
                                 (operators: the box's channels; every box event goes to each)
  platform notify channels add <name> --service S
                                 (as notify channels add, for the box)
  platform notify channels set <name> [--rename N] [--enable|--disable] [--url]
  platform notify channels remove <name> [--yes]
  platform notify channels test <name>
  platform notify channels rotate-secret <name>
  platform cleanup [--json]      (operators: each node's image cleanup: pending requests, latest runs, what they removed)
  platform cleanup run <node>    (clean up the node's images now, whatever its disk; queued until it runs)
  platform verifier-key replace <node>
                                 (operators: a new verifier key for a node whose key can't be read or is gone; gated routes are served again)
  platform encryption [--json]   (operators: what is encrypted at rest on the box, what is left to do, the command for each)
  backup list [--json]
  backup secret set <NAME>       (an organisation's own backup password; the value is read from stdin)
  backup secret delete <NAME> [--yes] [--force]
                                 (delete one for good; not one that a backup target in use needs)
  backup run <app>/<resource>
  backup check [--full] <app>/<resource>
  backup restore <app>/<resource> --from <target> [--snapshot <id>] [--replace]
                                 (put a backup back into the resource; default: its newest snapshot there)
  resource import postgres <app>/<db> --from-container <name> --database <name> --user <user> [--replace]
  resource import volume <app>/<volume> --from-path <dir> [--replace]
  upgrade [--to vX.Y.Z] [--yes] [--no-wait]   (ask the box to install a signed release; default: the latest)
  upgrade --check [--no-wait]    (ask the box to look for new releases now; installs nothing)
  upgrade --ssh <user@host> [--server-only|--agent-only] [--allow-downgrade] [--max-pause 5m] [--from <dir>]
                                 (recovery: copy this build over SSH, as before)
  self-update [--check] [--to vX.Y.Z] [--yes] [--json]
                                 (update sheerglass on this computer to a signed release; default: the newest)
  rollback --ssh <user@host> [--server-only|--agent-only] [--backup <UTC time>] [--accept-open] [--yes]
                                 (put back the release an upgrade replaced, database included)
  run <app> <service> [--image ref | --build] [--env NAME=value]... [--secret NAME]... [--timeout 1h] [--detach] -- <command> [args...]
                                 (a command in a throwaway container of the service; exits with its exit code)
  run <app> --job <name> [--detach]
  runs <app> [--job name] [--json]
  runs show <id> [--json]
  runs logs <id> [-f]
  runs stop <id> [--yes]
  db query <app> [resource] [--write] [--timeout 1h] [--detach] -- "SQL"
                                 (psql in a run beside the app's postgres resource; read-only unless --write)
  cp <app>:<volume>/<path> <local path> [--max 2GiB]
                                 (copy a file, or a directory as a tar, out of an app's volume)
  version

Every command takes --server <url> and --token-file <path>. They override
server and token_file in sheerglass/cli.yaml under the user config directory
(~/.config on Linux, %AppData% on Windows). self_update there says what happens
when this sheerglass is older than the server: remind (default), auto or off.
`

// DefaultPollInterval is how often deploy and resource import poll.
const DefaultPollInterval = 2 * time.Second

// CLI runs sheerglass commands.
type CLI struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// Runner runs git and docker.
	Runner Runner
	// ConfigPath is the config file; "" means DefaultConfigPath().
	ConfigPath string
	// PollInterval is how often deploy and resource import poll; 0 means
	// DefaultPollInterval.
	PollInterval time.Duration
	// UpgradeTimeout is how long `upgrade` follows the box (0: 30 minutes);
	// UpgradeRetry how long in a row it may be unreachable (0: 2 minutes).
	UpgradeTimeout, UpgradeRetry time.Duration
	// UpgradeCall bounds one poll (0: 15 s); UpgradeStall is how long a
	// request may stay unstarted and unpending (0: 3 minutes).
	UpgradeCall, UpgradeStall time.Duration
	// RunRetry is how long `run` and `runs logs -f` retry a lost connection
	// (0: 2 minutes); RunCall bounds one output long-poll (0: 40 s).
	RunRetry, RunCall time.Duration
	// Version is this build's version ("" prints "dev").
	Version string
	// Sleep waits between agent sign-in polls (nil: a timer).
	Sleep func(context.Context, time.Duration) error

	// jsonErrors prints a failure as JSON (the command line has --json).
	jsonErrors bool
	// args is the command line and ran the flags of the command it runs,
	// for the command a failure names (commandNow).
	args []string
	ran  *flags

	// clk is the clock of the agent token refresh and its lock, and of the
	// ages shown (nil: clock.Real); a fake in tests.
	clk clock.Clock

	// self is what self-update works on.
	self selfUpdater
	// seen is what the server told of its version.
	seen seenServer
	// updateAsked: this command already spoke of an older program.
	updateAsked bool
	// agent: the command used an agent's token (login --agent).
	agent bool
	// renewTried: docs asked for a new agent's token already.
	renewTried bool
	// used is the client of the server this command talked to.
	used *api.Client
}

func (c *CLI) version() string {
	if c.Version == "" {
		return "dev"
	}
	return c.Version
}

// New returns a CLI on the process's standard streams.
func New() *CLI {
	return &CLI{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Runner: ExecRunner{}}
}

// errHelpShown ends a command whose help was asked for.
var errHelpShown = errors.New("help shown")

// Run runs the command in args and returns the process exit code: errors
// are printed to stderr as "sheerglass: <message>" (or, with --json, as a
// JSON object), with the exit code exitFor gives.
func (c *CLI) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(c.Stderr, usage)
		return exitUsage
	}
	c.args, c.jsonErrors, c.renewTried = args, wantsJSON(args[1:]), false
	if runtime.GOOS == "windows" {
		c.tidySelf()
	}
	code := c.exitCode(c.dispatch(ctx, args[0], args[1:]))
	if code == 0 {
		c.afterCommand(ctx)
	}
	return code
}

// ExitError ends the command with exit code Code and prints nothing: the
// command already said what it had to. `run` uses it to pass on the exit
// code of the command it ran.
type ExitError struct{ Code int }

func (e ExitError) Error() string { return fmt.Sprintf("exit code %d", e.Code) }

// exitCode is the process exit code for err, printing it unless it is nil,
// a shown help or an ExitError.
func (c *CLI) exitCode(err error) int {
	var ee ExitError
	switch {
	case err == nil, errors.Is(err, errHelpShown):
		return 0
	case errors.As(err, &ee):
		return ee.Code
	}
	code := exitFor(err)
	msg := c.sayWhoIsOlder(explain(err))
	text := termSafe(msg.Error())
	if ae := (*api.Error)(nil); errors.As(err, &ae) {
		// The server's words: not a line of their own. What the CLI adds
		// around them (an old name's advice) keeps its lines.
		full, theirs := msg.Error(), ae.Error()
		if i := strings.Index(full, theirs); i >= 0 {
			text = termSafe(full[:i]) + termLine(theirs) + termSafe(full[i+len(theirs):])
		} else {
			text = termLine(full)
		}
	}
	if !c.jsonErrors {
		fmt.Fprintf(c.Stderr, "sheerglass: %s\n", text)
		if re := (*api.Error)(nil); errors.As(err, &re) && re.OldName {
			if cmd := c.commandNow(re); cmd != "" {
				fmt.Fprintf(c.Stderr, "if you mean %s, the command is: %s\n", termLine(re.RenamedTo), termLine(cmd))
			}
		}
		return code
	}
	out := errorJSON{Error: msg.Error(), Exit: code}
	var ae *api.Error
	if errors.As(err, &ae) {
		out.Code, out.Status, out.ErrorID = ae.Code, ae.Status, ae.ErrorID
		if ae.OldName {
			out.RenamedTo = &ae.RenamedTo
		}
	} else if code == exitUsage {
		out.Code = "usage"
	}
	if err := json.NewEncoder(c.Stderr).Encode(out); err != nil {
		fmt.Fprintf(c.Stderr, "sheerglass: %s\n", text)
	}
	return code
}

func (c *CLI) dispatch(ctx context.Context, name string, args []string) error {
	switch name {
	case "help", "-h", "-help", "--help":
		fmt.Fprint(c.Stdout, usage)
		return nil
	case "deploy":
		return c.deploy(ctx, args)
	case "redeploy":
		return c.redeploy(ctx, args)
	case "apps":
		return c.apps(ctx, args)
	case "app":
		return c.app(ctx, args)
	case "ps":
		return c.ps(ctx, args)
	case "status":
		return c.status(ctx, args)
	case "env":
		return c.env(ctx, args)
	case "domain":
		return c.domain(ctx, args)
	case "access":
		return c.access(ctx, args)
	case "dns":
		return c.dns(ctx, args)
	case "zones":
		return c.zones(ctx, args)
	case "docs":
		return c.docsCmd(ctx, args)
	case "secret":
		return c.secret(ctx, args)
	case "settings":
		return c.settings(ctx, args)
	case "logs":
		return c.logs(ctx, args)
	case "metrics":
		return c.metrics(ctx, args)
	case "audit":
		return c.audit(ctx, args)
	case "backup":
		return c.backup(ctx, args)
	case "join-token":
		return c.joinToken(ctx, args)
	case "nodes":
		return c.nodes(ctx, args)
	case "orgs":
		return c.orgs(ctx, args)
	case "members":
		return c.members(ctx, args)
	case "invite":
		return c.invite(ctx, args)
	case "roles":
		return c.roles(ctx, args)
	case "tokens":
		return c.tokens(ctx, args)
	case "notify":
		return c.notify(ctx, args)
	case "notifications":
		return c.notifications(ctx, args)
	case "grants":
		return c.grants(ctx, args)
	case "invites":
		return c.invites(ctx, args)
	case "platform":
		return c.platform(ctx, args)
	case "login":
		return c.login(ctx, args)
	case "org":
		return c.orgUse(ctx, args)
	case "account":
		return c.account(ctx, args)
	case "accept-invite":
		return c.acceptInvite(ctx, args)
	case "recovery-key":
		return c.recoveryKey(ctx, args)
	case "upgrade":
		return c.upgrade(ctx, args)
	case "self-update":
		return c.selfUpdateCmd(ctx, args)
	case "rollback":
		return c.rollback(ctx, args)
	case "run":
		return c.run(ctx, args)
	case "db":
		return c.db(ctx, args)
	case "runs":
		return c.runs(ctx, args)
	case "cp":
		return c.cp(ctx, args)
	case "version", "--version":
		fmt.Fprintln(c.Stdout, c.version())
		return nil
	case "resource":
		return c.resource(ctx, args)
	}
	if strings.HasPrefix(name, "-") {
		return flagFirst(name)
	}
	return unknownCommand(name)
}

// flags is one command's flag set, with the connection flags every
// command takes.
type flags struct {
	*flag.FlagSet
	usage             string
	out               io.Writer
	server, tokenFile string
	insecureHTTP      bool     // --insecure-http
	pin               string   // --pin, on the commands that take it
	args              []string // what parse was given
}

// addPinFlag gives the command --pin: the server key to trust, saved to the
// config's server_pins once the command has worked.
func (f *flags) addPinFlag() {
	f.StringVar(&f.pin, "pin", "", "trust the server key with this pin (sha256:..., from `sheerglassd tls fingerprint`); saved to server_pins on success")
}

// newFlags returns the flags of the command used as usage ("deploy [--dir
// .]").
func (c *CLI) newFlags(name, usage string) *flags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := &flags{FlagSet: fs, usage: usage, out: c.Stdout}
	fs.StringVar(&f.server, "server", "", "control plane URL (overrides the config file)")
	fs.StringVar(&f.tokenFile, "token-file", "", "token file (overrides the config file)")
	fs.BoolVar(&f.insecureHTTP, "insecure-http", false, "speak plain http:// to a server that is not on this machine (anyone on the path reads passwords, codes and tokens); use https:// with --pin instead")
	c.ran = f
	return f
}

// parse parses flags anywhere among args and returns the other arguments;
// everything after "--" is an argument.
func (f *flags) parse(args []string) ([]string, error) {
	f.args = args
	var pos []string
	for {
		if err := f.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprintf(f.out, "usage: sheerglass %s\n\nflags:\n", f.usage)
				f.SetOutput(f.out)
				f.PrintDefaults()
				return nil, errHelpShown
			}
			return nil, errFlag{err}
		}
		rest := f.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
}

// usageError is the error of a command given the wrong arguments.
func (f *flags) usageError() error { return usageErr{"usage: sheerglass " + f.usage} }

// config is the config file with the flags' overrides; it must name a
// server and a token file.
func (c *CLI) config(f *flags) (Config, error) {
	path, err := c.configPath()
	if err != nil {
		return Config{}, err
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return Config{}, err
	}
	if f.server != "" {
		cfg.Server = f.server
	}
	if f.tokenFile != "" {
		cfg.TokenFile = f.tokenFile
	}
	cfg.InsecureHTTP = f.insecureHTTP
	if f.pin != "" {
		pin, err := api.NormalizePin(f.pin)
		if err != nil {
			return Config{}, fmt.Errorf("--pin: %w", err)
		}
		if !slices.Contains(cfg.ServerPins, pin) {
			cfg.ServerPins = append(cfg.ServerPins, pin)
		}
	}
	if cfg.Server == "" {
		return Config{}, fmt.Errorf("no server: set server in %s or pass --server", path)
	}
	if cfg.TokenFile == "" {
		return Config{}, fmt.Errorf("no token file: set token_file in %s or pass --token-file", path)
	}
	return cfg, nil
}

// client returns an API client from the flags and the config file.
func (c *CLI) client(f *flags) (*api.Client, error) {
	cfg, err := c.config(f)
	if err != nil {
		return nil, err
	}
	tf, err := readTokenFile(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	if tf.needsRenewal(c.now()) {
		if tf, err = c.renewAgentToken(context.Background(), cfg, lockWait, false); err != nil {
			return nil, err
		}
	}
	cl, err := c.apiClient(cfg, tf.Access)
	if err != nil {
		return nil, err
	}
	if c.agent = tf.agent(); c.agent {
		// An agent's request may be held for a person's approval: say where
		// to approve it (on stderr, never stdout) and wait for the answer.
		// Ctrl-C ends the wait through the command's context.
		cl.ApprovalWait = c.Stderr
		cl.ApprovalPoll = approvalPoll
		cl.Clock = c.clock()
	}
	return cl, nil
}

// approvalPoll is how often a waiting command asks about its approval; zero
// is the client's 3 seconds. A variable so tests need not wait.
var approvalPoll time.Duration

// configPath is the config file's path.
func (c *CLI) configPath() (string, error) {
	if c.ConfigPath != "" {
		return c.ConfigPath, nil
	}
	return DefaultConfigPath()
}

// apiClient is the client for cfg.Server. An https:// server is spoken to
// only through its pinned key (cfg.ServerPins, any one of them; the private
// listener's certificate is self-signed and the system roots are never
// consulted), with no fallback to plain http whatever goes wrong; with no pin
// it is ordinary https (the system roots: the public hostname). An http://
// server is spoken to only on this machine (loopback, localhost), unless
// cfg.InsecureHTTP (--insecure-http), with a warning on every command; a
// host name never, and never with a pin configured: a pin over http
// protects nothing, so that is an error too rather than a quiet downgrade.
func (c *CLI) apiClient(cfg Config, token string) (*api.Client, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("server %q is not a URL such as https://100.64.0.1:7700", shownServer(cfg.Server))
	}
	cl := api.NewClient(cfg.Server, token)
	cl.Notice = c.Stderr
	cl.ServerVersion = func(v string) { c.noteServer(cfg.Server, v) }
	c.used = cl
	switch u.Scheme {
	case "https":
		if len(cfg.ServerPins) == 0 {
			break // the web PKI (the system roots), as a tenant's CLI reaches the public hostname
		}
		hc, err := api.PinnedHTTPClient(cl.HTTP, cfg.ServerPins)
		if err != nil {
			return nil, fmt.Errorf("server_pins: %w", err)
		}
		cl.HTTP = hc
	case "http":
		h := u.Hostname()
		if !plainHTTPHost(h) {
			return nil, fmt.Errorf("server %s is plain http:// to a host name, which anyone on the path could read or change: use https://%s", shownServer(cfg.Server), u.Host)
		}
		if len(cfg.ServerPins) > 0 {
			return nil, fmt.Errorf("a pin is set but the server %s is http://, which no pin protects: use https://%s, or remove server_pins", shownServer(cfg.Server), u.Host)
		}
		if !loopbackHost(h) {
			if !cfg.InsecureHTTP {
				return nil, fmt.Errorf("server %s is plain http:// to another machine: anyone on the path could read the password, codes and tokens, or change what is sent. "+
					"Use https://%s with --pin (from `sheerglassd tls fingerprint` on the box), or pass --insecure-http to send them in the clear all the same", shownServer(cfg.Server), u.Host)
			}
			fmt.Fprintf(c.Stderr, "warning: --insecure-http: speaking plain http:// to %s, so anyone on the path can read the password, codes and tokens; use https://%s with --pin instead\n",
				shownServer(cfg.Server), u.Host)
		}
	default:
		return nil, fmt.Errorf("server %q must start with https:// or http://", shownServer(cfg.Server))
	}
	return cl, nil
}

// shownServer is a server's address as a message may name it: without a name
// and password before an "@", also where it is no valid address.
func shownServer(server string) string {
	at := strings.LastIndex(server, "@")
	if at < 0 {
		return server
	}
	for _, scheme := range []string{"https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(server), scheme) {
			return scheme + server[at+1:]
		}
	}
	return server[at+1:]
}

// plainHTTPHost is whether a host may be spoken to over plain http: an IP
// literal (a private address such as a tailnet's) or localhost. A host name
// is the public hostname or something like it, and gets https only.
func plainHTTPHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	_, err := netip.ParseAddr(strings.SplitN(h, "%", 2)[0])
	return err == nil
}

// loopbackHost is whether a host is this machine: localhost or a loopback
// address. Plain http to it crosses no network.
func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(strings.SplitN(h, "%", 2)[0])
	return err == nil && a.Unmap().IsLoopback()
}

// savePin adds the --pin of a command that has worked to the config file.
func (c *CLI) savePin(f *flags) error {
	if f.pin == "" {
		return nil
	}
	pin, err := api.NormalizePin(f.pin)
	if err != nil {
		return err
	}
	path, err := c.configPath()
	if err != nil {
		return err
	}
	return addServerPin(path, pin)
}

// isTerminal reports whether r is an interactive terminal.
func isTerminal(r io.Reader) (*os.File, bool) {
	f, ok := r.(*os.File)
	return f, ok && term.IsTerminal(int(f.Fd()))
}
