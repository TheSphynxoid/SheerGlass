package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const (
	defaultInvite   = "/etc/sheerglass/invite"
	defaultBoxToken = "/etc/sheerglass/box.token"
)

// stdin is where claim-owner reads the password; prompts go to promptOut.
// Tests replace them.
var (
	stdin     io.Reader = os.Stdin
	promptOut io.Writer = os.Stderr
)

// isRoot reports whether this process runs as root on Linux; tests
// replace it.
var isRoot = func() bool { return runtime.GOOS == "linux" && os.Geteuid() == 0 }

// upgradeTokenFile is the API token the upgrade commands use by default:
// box when that file exists, else owner.
func upgradeTokenFile(box, owner string) string {
	if _, err := os.Stat(box); err == nil {
		return box
	}
	return owner
}

// openState opens the state database in cfgPath's state_dir, which must
// exist (init made it), with its master key. It never
// migrates it: a database whose schema is not this binary's (one the server
// hasn't brought up to date, or one newer than this binary) is refused and
// left untouched, so no command moves a restored database forward under the
// release that runs it. The caller closes it.
func openState(cfgPath string) (*config.Server, *store.Store, error) {
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	dbPath := filepath.Join(cfg.StateDir, stateDB)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, nil, fmt.Errorf("no state database at %s. If SheerGlass ran on this box, see \"The state database is missing\" in docs/install.md; "+
			"on a new box, run `sheerglassd init` first: %w", dbPath, err)
	}
	keys, err := loadMasters(cfg.StateDir)
	if err != nil {
		return nil, nil, err
	}
	if os.Geteuid() == 0 {
		// As root (a key bound to the TPM needs it): the files SQLite adds
		// beside the database are the server's, even if this is killed.
		prepareDBFiles(dbPath)
	}
	st, err := store.OpenCurrent(context.Background(), dbPath, keys.options())
	if err != nil {
		return nil, nil, wrongKey(err, cfg.StateDir)
	}
	return cfg, st, nil
}

// readPassword reads a new password: on a terminal twice, without echo;
// otherwise one line of stdin (its line ending removed).
func readPassword() (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		ask := func(prompt string) (string, error) {
			fmt.Fprint(promptOut, prompt)
			b, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(promptOut)
			if err != nil {
				return "", fmt.Errorf("read the password: %w", err)
			}
			return string(b), nil
		}
		pw, err := ask("Password (at least 12 characters): ")
		if err != nil {
			return "", err
		}
		again, err := ask("Password again: ")
		if err != nil {
			return "", err
		}
		if pw != again {
			return "", errors.New("the passwords differ")
		}
		return pw, nil
	}
	fmt.Fprint(promptOut, "Password: ")
	s, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", errors.New("read the password: no answer on stdin")
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r"), nil
}

// runClaimOwner turns an older box's old owner token into an operator account
// that owns the default organisation. Run it as the sheerglass user or
// root; the password comes from the terminal or stdin, never a flag.
func runClaimOwner(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("claim-owner", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	name := fs.String("name", "", "the account to create (a lowercase letter, then lowercase letters, digits and dashes)")
	boxPath := fs.String("box-token-file", defaultBoxToken, "the box token the upgrade path uses (only checked for)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("claim-owner: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if *name == "" {
		return errors.New("claim-owner: --name is required")
	}
	cfg, st, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("claim-owner: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	if exists, err := st.AnyOperator(ctx); err != nil {
		return err
	} else if exists {
		return errors.New("claim-owner: an operator account already exists; claim-owner is only for a box that has none")
	}
	pw, err := readPassword()
	if err != nil {
		return err
	}
	log := audit.New(st)
	res, err := api.ClaimOwner(ctx, st, log, secrets.New(log), cfg.OrgDefault, *name, pw)
	if err != nil {
		return fmt.Errorf("claim-owner: %w", err)
	}
	fmt.Fprintf(out, "Your account %s is ready. You are an operator of this box and the owner of organisation %s.\n"+
		"The old owner token (from before accounts) still works and now counts as you; you can retire it once\n"+
		"you have signed in. The steps are below.\n\n"+
		"1. Set up your authenticator app with this (shown once):\n", *name, cfg.OrgDefault)
	if err := identity.WriteEnrolment(out, res.TOTPURI); err != nil {
		return err
	}
	step3 := "On the box: sudo sheerglassd box-token\n   (this gives the box its own token, for upgrades)"
	if _, err := os.Stat(*boxPath); err == nil {
		step3 = "Done: the box already has its own token at " + *boxPath
	}
	fmt.Fprintf(out, `
2. On your laptop, sign in and confirm the authenticator: sheerglass login --confirm
3. %s
4. Keep a root-only copy of /etc/sheerglass/owner.token until you will never roll back past v0.8.0.
5. Then retire the old owner token: sudo sheerglassd revoke-legacy-tokens
   Do step 3 before step 5.
`, step3)
	return nil
}

// runBoxToken mints the box token, the upgrade path's API token, replacing
// any earlier one, and writes it to its file (0600). Root only: the file
// is root's. The token is never printed.
func runBoxToken(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("box-token", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	path := fs.String("box-token-file", defaultBoxToken, "where to write the box token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("box-token: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if !isRoot() {
		return errors.New("box-token runs as root on the box (sudo sheerglassd box-token)")
	}
	cfg, st, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("box-token: %w", err)
	}
	defer st.Close()
	if err := replaceBoxToken(context.Background(), st, cfg.OrgDefault, *path); err != nil {
		return err
	}
	fmt.Fprintf(out, "The box now has its own token, written to %s (mode 0600). Any earlier box token no longer works.\n"+
		"sheerglassd upgrade and rollback use it from now on, instead of the old owner token.\n", *path)
	return nil
}

// replaceBoxToken mints org's box token and puts it at path: written to a
// temporary file beside it inside the store's transaction, renamed over
// path once the transaction committed. A failure before the commit leaves
// the earlier token and file as they were.
func replaceBoxToken(ctx context.Context, st *store.Store, org, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var tmp string
	defer func() {
		if tmp != "" {
			os.Remove(tmp)
		}
	}()
	err := api.CreateBoxToken(ctx, st, audit.New(st), org, func(tok string) error {
		f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
		if err != nil {
			return err
		}
		tmp = f.Name()
		if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
			f.Close()
			return err
		}
		if _, err := f.WriteString(tok + "\n"); err != nil {
			f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	})
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("the new box token is stored but %s could not be written (%w); run sheerglassd box-token again", path, err)
	}
	tmp = ""
	return nil
}

// runRevokeLegacyTokens retires the old owner tokens (kinds legacy-owner), once the box
// token (which the upgrade path uses in their place) is there and works.
func runRevokeLegacyTokens(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("revoke-legacy-tokens", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	boxPath := fs.String("box-token-file", defaultBoxToken, "the box token, which must work first")
	ownerPath := fs.String("owner-token-file", defaultOwnerToken, "the owner token's file, left for you to delete")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("revoke-legacy-tokens: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	raw, err := os.ReadFile(*boxPath)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("revoke-legacy-tokens: there is no box token at %s; run `sudo sheerglassd box-token` first "+
			"(without it upgrades would still rely on the old owner token this retires)", *boxPath)
	}
	if err != nil {
		return fmt.Errorf("revoke-legacy-tokens: read the box token (run as root): %w", err)
	}
	_, st, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("revoke-legacy-tokens: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	ok, err := api.BoxTokenWorks(ctx, st, strings.TrimSpace(string(raw)))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("revoke-legacy-tokens: the box token in %s no longer works; run `sudo sheerglassd box-token` "+
			"to mint a new one first", *boxPath)
	}
	n, err := api.RevokeLegacyOwnerTokens(ctx, st, audit.New(st))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Retired %d old owner token(s); they no longer work.\n"+
		"The file %s is still there: once you have a root-only copy (step 4 above), delete it with: sudo rm %s\n", n, *ownerPath, *ownerPath)
	return nil
}

// prepareDBFiles makes the WAL files beside db, where they are missing, as
// empty files of db's owner, so that SQLite run as root opens them instead of
// making files of root's, which the server could not open.
func prepareDBFiles(db string) {
	for _, p := range []string{db + "-wal", db + "-shm"} {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			continue // there already, or it can't be made: SQLite says
		}
		f.Close()
		_ = upgrade.ChownLike(db, p)
	}
}
