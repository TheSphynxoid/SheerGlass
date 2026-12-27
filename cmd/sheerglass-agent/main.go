// Command sheerglass-agent runs on each machine: it joins the control plane,
// then pulls, persists and applies its assignment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/nodump"
	"github.com/TheSphynxoid/sheerglass/internal/runtime/docker"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const usage = `usage: sheerglass-agent <subcommand> [flags]

subcommands:
  join --server URL --token JOIN_TOKEN [--reset-state]
                                         register this machine with the control plane
  run                                    pull and apply this machine's assignment
  rotate-key [--config FILE]             stage a new node key pair (node.key.next); the running agent
                                         proves it holds the old key, the server re-seals this node's
                                         secrets to the new one, and the agent switches to it
  pins list|add <pin>|remove <pin> [--config FILE]
                                         the control plane's key pins saved by join (state_dir/server-pin);
                                         for retiring the old pin after a certificate rotation
  audit-heads [--org ID] [--config FILE]
                                         print the heads of the audit logs this node keeps
                                         (state_dir/audit-heads); with --org, the one line of that
                                         organisation's log, for sheerglass audit verify --head
  version                                print the build's version
  release-config [--path FILE]           write /etc/sheerglass/release.yaml with this build's
                                         root keys, unless it exists (lets the agent follow the server)
  self-upgrade --to VERSION | --stage DIR
                                         (root, started by the agent) fetch, verify and install
                                         the agent of the server's release; rolls back on failure
`

const defaultConfig = "/etc/sheerglass/agent.yaml"

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	// Before anything reads a key: no core dump, nothing in /proc for another
	// process. After the self-upgrade's exec, which clears the mark, the new
	// program sets it again here. A failure is said, and stops nothing.
	if allowed, err := nodump.Set(); err != nil {
		fmt.Fprintf(os.Stderr, "sheerglass-agent: warning: core dumps could not be turned off: %v\n", err)
	} else if allowed {
		fmt.Fprintf(os.Stderr, "sheerglass-agent: warning: core dumps are allowed (%s=1): a dump would hold keys and passwords\n", nodump.AllowEnv)
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "sheerglass-agent: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New("no subcommand\n" + usage)
	}
	switch args[0] {
	case "join":
		return runJoin(args[1:], out)
	case "run":
		return runRun(args[1:])
	case "rotate-key":
		return runRotateKey(args[1:], out)
	case "pins":
		return runPins(args[1:], out)
	case "audit-heads":
		return runAuditHeads(args[1:], out)
	case "version", "--version":
		_, err := fmt.Fprintln(out, version)
		return err
	case "release-config":
		return runReleaseConfig(args[1:], out)
	case "self-upgrade":
		return runSelfUpgrade(args[1:], out)
	default:
		return fmt.Errorf("unknown subcommand %q\n%s", args[0], usage)
	}
}

func runJoin(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "agent config file")
	server := fs.String("server", "", "control plane URL (default: server from the config)")
	token := fs.String("token", "", "single-use join token")
	reset := fs.Bool("reset-state", false, "set aside a persisted assignment that belongs to another node id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return errors.New("join: --token is required")
	}
	cfg, err := config.LoadAgent(*cfgPath)
	if err != nil {
		return err
	}
	if *server != "" {
		cfg.Server = *server
	}
	facts, err := agent.Facts(cfg)
	if err != nil {
		return fmt.Errorf("gather machine facts: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The node's sealing key is made (or the one in the state dir kept)
	// before anything is sent or written: a node that cannot hold a key
	// does not join.
	key, _, err := seal.LoadOrCreate(filepath.Join(cfg.StateDir, agent.KeyFile))
	if err != nil {
		return fmt.Errorf("node key: %w", err)
	}
	tokenPin, _ := api.ParseJoinToken(*token)
	c, err := newClient(cfg, "", tokenPin, out)
	if err != nil {
		return fmt.Errorf("join: %w", err)
	}
	resp, err := c.Register(ctx, *token, agent.NodeInfo(facts), seal.EncodePublic(key.Public))
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	// Checked before anything is written, so a refusal leaves the old token,
	// node id and assignment in place.
	if err := agent.PrepareJoin(cfg.StateDir, resp.NodeID, *reset, time.Now()); err != nil {
		return err
	}
	// The pin first: a join that stops half way never leaves a node token that
	// has no pin to go with it.
	if tokenPin != "" {
		if err := agent.WriteFileAtomic(filepath.Join(cfg.StateDir, agent.ServerPinFile), []byte(tokenPin+"\n")); err != nil {
			return fmt.Errorf("write server pin: %w", err)
		}
	}
	if err := agent.WriteFileAtomic(cfg.TokenFile, []byte(resp.NodeToken+"\n")); err != nil {
		return fmt.Errorf("write node token: %w", err)
	}
	if err := agent.WriteFileAtomic(filepath.Join(cfg.StateDir, agent.NodeIDFile), []byte(resp.NodeID+"\n")); err != nil {
		return fmt.Errorf("write node id: %w", err)
	}
	fmt.Fprintf(out, "joined as %s (node %s); node token written to %s\nstart it with: sheerglass-agent run\n",
		cfg.NodeName, resp.NodeID, cfg.TokenFile)
	return nil
}

func readTrimmed(path, what string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s (run `sheerglass-agent join` first): %w", what, err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s in %s is empty", what, path)
	}
	return s, nil
}

func runRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "agent config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadAgent(*cfgPath)
	if err != nil {
		return err
	}
	tok, err := readTrimmed(cfg.TokenFile, "node token")
	if err != nil {
		return err
	}
	id, err := readTrimmed(filepath.Join(cfg.StateDir, agent.NodeIDFile), "node id")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "sheerglass-agent: node %s (%s) following %s\n", cfg.NodeName, id, cfg.Server)
	rt, err := docker.New(cfg.DataRoot)
	if err != nil {
		return err
	}
	defer rt.Close()
	rt.AuthFile = cfg.RegistryAuthFile
	// The Docker socket goes only into the images this node names.
	rt.SocketImages = cfg.DockerSocketImages
	// Where ssh's and rclone's config can't tell a backup target's host.
	rt.BackupHosts = cfg.BackupHosts
	// What the driver made and was told, kept with the node's state.
	rt.RecordFile = filepath.Join(cfg.StateDir, "containers.json")
	rt.Logf = func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
	// No pinned subnet may hold the control plane's address.
	rt.ControlPlane = docker.LookupControlPlane(cfg.Server)
	c, err := newClient(cfg, tok, "", os.Stderr)
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	ag := agent.New(c, id, cfg.StateDir, rt)
	// The verifier reads its peers' addresses and sg-edge's subnet through
	// the driver.
	var _ agent.PeerAddrs = rt
	var _ interface {
		NetworkSubnets(context.Context, string) ([]string, error)
	} = rt
	// The login comes sealed; the agent opens it with the node's key.
	rt.PullLogin = func(ctx context.Context, ref, org string) (*model.RegistryAuth, bool, error) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return ag.RegistryLogin(ctx, ref, org)
	}
	ag.DataRoot = cfg.DataRoot
	ag.RsyncPath = cfg.RsyncPath
	ag.ImportRoots = cfg.ImportRoots
	ag.BackupTimeout = cfg.BackupTimeout
	ag.BackupLongTimeout = cfg.BackupLongTimeout
	ag.BackupAllowSymlinkFollow = cfg.BackupAllowSymlinkFollow
	ag.RegistryAuthFile = cfg.RegistryAuthFile
	ag.Version = version
	ag.Follower = newFollower(cfg.StateDir)
	// Repositories are named in the backup state with a key of the node's
	// own: the file never gives away a hash of a URL with its password.
	names, err := backup.RepoNamer(cfg.StateDir)
	if names == nil {
		log.Printf("sheerglass-agent: ERROR: %v; repositories are named with a key of this run only, and the backup state is not renamed", err)
	} else if err != nil {
		log.Printf("sheerglass-agent: ERROR: %v; a check or a size measurement may run early", err)
	}
	// A command cut short is unlocked after a restart too (UnlockFile).
	ag.EnableBackups(&backup.Restic{Runner: backup.ExecRunner{Path: cfg.ResticPath, AllowSymlinkFollow: cfg.BackupAllowSymlinkFollow}, DataRoot: cfg.DataRoot, Names: names, Unit: backup.AgentUnit,
		Allow: rt.RepoOK, StateDir: cfg.StateDir})
	err = ag.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// runRotateKey stages a new node key pair. It changes nothing the control
// plane holds: the running agent (or the next start) asks the server for a
// challenge, answers it with the old key and sends the new public key.
func runRotateKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rotate-key", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "agent config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("rotate-key: unexpected argument %q", fs.Arg(0))
	}
	cfg, err := config.LoadAgent(*cfgPath)
	if err != nil {
		return err
	}
	id, err := agent.RotateKey(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("rotate-key: %w", err)
	}
	fmt.Fprintf(out, "staged node key %s in %s\n"+
		"the running agent sends it, with proof of the old key, at its next poll; if it is stopped, at its next start\n",
		id, filepath.Join(cfg.StateDir, agent.KeyNextFile))
	return nil
}

// newFollower is the agent's Follower on this box: on Linux, it starts
// `self-upgrade --to` in a transient unit with systemd-run; elsewhere
// (development) it is nil.
func newFollower(stateDir string) *agent.Follower {
	if goruntime.GOOS != "linux" {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sheerglass-agent: cannot find its own binary (%v); it will not follow the server's version\n", err)
		return nil
	}
	return &agent.Follower{
		Version: version, Exe: exe,
		ReleaseConfig: config.DefaultReleaseFile,
		UpdateStatus:  filepath.Join(updateStateDir, updateStatus),
		ResultFile:    filepath.Join(stateDir, agent.UpgradeResultFile),
		Start: func(ctx context.Context, argv []string) error {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s: %v: %s", argv[0], err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		Now:  time.Now,
		Logf: log.Printf,
	}
}

// runReleaseConfig writes release.yaml with this build's defaults (the
// repository, the API and the root keys built into this binary) unless the
// file is already there: changing root keys is the owner's deliberate step.
func runReleaseConfig(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release-config", flag.ContinueOnError)
	path := fs.String("path", config.DefaultReleaseFile, "where to write release.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("release-config: unexpected argument %q", fs.Arg(0))
	}
	wrote, err := upgrade.EnsureReleaseConfig(*path)
	if err != nil {
		return fmt.Errorf("release-config: %w", err)
	}
	if wrote {
		fmt.Fprintf(out, "wrote %s\n", *path)
	} else {
		fmt.Fprintf(out, "%s exists; left as it is\n", *path)
	}
	return nil
}

// runAuditHeads prints the heads of the audit logs that the node keeps: the
// file, or with --org the line of one organisation's log.
func runAuditHeads(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit-heads", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "agent config file")
	org := fs.String("org", "", "print only the head of this organisation's log (\"_platform\" for the platform's)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("audit-heads: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cfg, err := config.LoadAgent(*cfgPath)
	if err != nil {
		return err
	}
	if *org != "" {
		line, err := agent.HeadLine(cfg.StateDir, *org)
		if err != nil {
			return fmt.Errorf("audit-heads: %w", err)
		}
		_, err = fmt.Fprintln(out, line)
		return err
	}
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, agent.HeadsFile))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("audit-heads: this node keeps no heads yet: the agent asks every quarter of an hour, from v0.20.0 on, and a server older than that answers nothing")
	}
	if err != nil {
		return fmt.Errorf("audit-heads: %w", err)
	}
	_, err = out.Write(b)
	return err
}
