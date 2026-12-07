package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
)

const (
	loginUsage        = "login [--org slug] [--confirm] [--pin sha256:...]"
	orgUsage          = "org use <slug>"
	acceptInviteUsage = "accept-invite <code> [--pin sha256:...]"
	// confirmTries is how many codes accept-invite asks for.
	confirmTries = 3
)

// errSignInRefused is the CLI's word for the server's uniform 401.
var errSignInRefused = errors.New("sign-in refused: wrong account name, password or code, or too many attempts " +
	"(an account locks for 15 minutes after 5 failures)")

// prompter reads answers from stdin: a terminal without echo for secrets,
// otherwise one line per answer. Prompts go to stderr.
type prompter struct {
	in  *bufio.Reader
	tty *os.File
	out io.Writer
}

func (c *CLI) prompter() *prompter {
	p := &prompter{in: bufio.NewReader(c.Stdin), out: c.Stderr}
	if f, ok := isTerminal(c.Stdin); ok {
		p.tty = f
	}
	return p
}

// line asks for an answer that may be echoed.
func (p *prompter) line(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt)
	s, err := p.in.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", fmt.Errorf("read %s: no answer on stdin", strings.TrimSuffix(strings.TrimSpace(prompt), ":"))
	}
	return strings.TrimSpace(s), nil
}

// secret asks for an answer that is never echoed. Off a terminal it reads
// one line; only its line ending is removed.
func (p *prompter) secret(prompt string) (string, error) {
	if p.tty == nil {
		fmt.Fprint(p.out, prompt)
		s, err := p.in.ReadString('\n')
		if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
			return "", fmt.Errorf("read %s: no answer on stdin", strings.TrimSuffix(strings.TrimSpace(prompt), ":"))
		}
		return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r"), nil
	}
	fmt.Fprint(p.out, prompt)
	b, err := term.ReadPassword(int(p.tty.Fd()))
	fmt.Fprintln(p.out)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", strings.TrimSuffix(strings.TrimSpace(prompt), ":"), err)
	}
	return string(b), nil
}

// savePinIfAnswered saves --pin once the server has answered under it (the
// answer may be a refusal: the handshake proved the key), never after a
// failure to reach or to trust the server.
func (c *CLI) savePinIfAnswered(f *flags, err error) error {
	var ae *api.Error
	if err != nil && !errors.As(err, &ae) {
		return nil
	}
	if err := c.savePin(f); err != nil {
		return fmt.Errorf("the pin worked but could not be saved to the config (add it under server_pins): %w", err)
	}
	return nil
}

// signInErr turns the server's 401 into errSignInRefused.
func signInErr(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return errSignInRefused
	}
	return err
}

// signedIn writes res's token to the token file and says who and where.
func (c *CLI) signedIn(res api.SignInResponse, tokenFile string) error {
	if err := writeToken(tokenFile, res.Token); err != nil {
		return err
	}
	if res.Org.ID == "" {
		fmt.Fprintf(c.Stdout, "signed in as %s to the platform (an operator of no organisation: only `sheerglass platform` "+
			"and `invite --platform` work) until %s; token written to %s\n", res.Account, when(res.ExpiresAt), tokenFile)
		return nil
	}
	fmt.Fprintf(c.Stdout, "signed in as %s to %s (%s) until %s; token written to %s\n",
		res.Account, res.Org.Slug, res.Org.Name, when(res.ExpiresAt), tokenFile)
	var others []string
	for _, o := range res.Orgs {
		if o.ID != res.Org.ID {
			others = append(others, o.Slug)
		}
	}
	if len(others) > 0 {
		fmt.Fprintf(c.Stdout, "your other organisations: %s (sheerglass org use <slug>)\n", strings.Join(others, ", "))
	}
	return nil
}

// login asks for the account's name, password and code, signs in to the
// organisation (the first by name without --org) and writes the token to
// the token file. --confirm is the first sign-in of an account whose code
// accept-invite did not confirm, or of an account whose TOTP an operator
// reset: the server then answers the password with a new TOTP URI, printed
// once, and a code from it confirms it.
func (c *CLI) login(ctx context.Context, args []string) error {
	f := c.newFlags("login", loginUsage)
	org := f.String("org", "", "organisation slug (default: your first by name)")
	confirm := f.Bool("confirm", false, "confirm a new account's authenticator code (after accept-invite)")
	f.addPinFlag()
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	return c.signIn(ctx, f, *org, *confirm)
}

// orgUse signs in again for another organisation.
func (c *CLI) orgUse(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "use" {
		return errors.New("usage: sheerglass " + orgUsage)
	}
	f := c.newFlags("org use", orgUsage)
	pos, err := f.parse(args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	return c.signIn(ctx, f, pos[0], false)
}

func (c *CLI) signIn(ctx context.Context, f *flags, org string, confirm bool) error {
	cfg, err := c.config(f)
	if err != nil {
		return err
	}
	p := c.prompter()
	name, err := p.line("account: ")
	if err != nil {
		return err
	}
	pw, err := p.secret("password: ")
	if err != nil {
		return err
	}
	prompt := "authenticator code: "
	if confirm {
		prompt = "authenticator code (empty after a TOTP reset): "
	}
	code, err := p.secret(prompt)
	if err != nil {
		return err
	}
	cl, err := c.apiClient(cfg, "")
	if err != nil {
		return err
	}
	body := api.SignInBody{Account: name, Password: pw, TOTP: code, Org: org}
	var res api.SignInResponse
	if confirm {
		res, err = cl.ConfirmTOTP(ctx, body)
	} else {
		res, err = cl.SignIn(ctx, body)
	}
	if perr := c.savePinIfAnswered(f, err); perr != nil {
		return perr
	}
	if err != nil {
		return signInErr(err)
	}
	if res.TOTPURI != "" {
		fmt.Fprintf(c.Stdout, "Your authenticator was reset. Add %s to your authenticator app; it will not be shown again.\n", res.Account)
		if err := identity.WriteEnrolment(c.Stdout, res.TOTPURI); err != nil {
			return err
		}
		fmt.Fprintln(c.Stdout)
		return c.confirmCodes(ctx, cl, p, res.Account, pw, org, cfg.TokenFile)
	}
	return c.signedIn(res, cfg.TokenFile)
}

// confirmCodes asks for codes (confirmTries at most) until one confirms
// account's pending TOTP, then signs in.
func (c *CLI) confirmCodes(ctx context.Context, cl *api.Client, p *prompter, account, pw, org, tokenFile string) error {
	for try := 1; ; try++ {
		code, err := p.secret("authenticator code: ")
		if err != nil {
			return err
		}
		res, err := cl.ConfirmTOTP(ctx, api.SignInBody{Account: account, Password: pw, TOTP: code, Org: org})
		if err == nil {
			return c.signedIn(res, tokenFile)
		}
		if err = signInErr(err); !errors.Is(err, errSignInRefused) {
			return err
		}
		if try == confirmTries {
			return errors.New("the code was refused; your account exists but its authenticator code is not confirmed: " +
				"run `sheerglass login --confirm` with a fresh code")
		}
		fmt.Fprintln(c.Stderr, "that code was refused; try the next one")
	}
}

// acceptInvite creates an account from an invite code: it asks for a name
// and a password (twice), prints the TOTP URI once, then asks for a code
// from it, which confirms it and signs in.
func (c *CLI) acceptInvite(ctx context.Context, args []string) error {
	f := c.newFlags("accept-invite", acceptInviteUsage)
	f.addPinFlag()
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	cfg, err := c.config(f)
	if err != nil {
		return err
	}
	p := c.prompter()
	name, err := p.line("account name (lowercase letters, digits and dashes): ")
	if err != nil {
		return err
	}
	pw, err := p.secret("password: ")
	if err != nil {
		return err
	}
	again, err := p.secret("password again: ")
	if err != nil {
		return err
	}
	if pw != again {
		return errors.New("the passwords do not match; nothing was sent")
	}
	cl, err := c.apiClient(cfg, "")
	if err != nil {
		return err
	}
	acc, err := cl.AcceptInvite(ctx, strings.TrimSpace(pos[0]), name, pw)
	if perr := c.savePinIfAnswered(f, err); perr != nil {
		return perr
	}
	if err != nil {
		return noSavedToken(err)
	}
	fmt.Fprintf(c.Stdout, "Account %s created. Add it to your authenticator app; it will not be shown again.\n", name)
	if err := identity.WriteEnrolment(c.Stdout, acc.TOTPURI); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout)
	return c.confirmCodes(ctx, cl, p, name, pw, "", cfg.TokenFile)
}

const accountUsage = "account rotate-totp"

// account runs the commands on your own account.
func (c *CLI) account(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "rotate-totp" {
		return errors.New("usage: sheerglass " + accountUsage)
	}
	return c.rotateTOTP(ctx, args[1:])
}

// rotateTOTP replaces your authenticator: it asks for your password and a
// code from the current one, prints the new seed once, and asks for a code
// from it (confirmTries times). Until a code is accepted the old
// authenticator keeps working. A confirmed replacement ends your other
// sessions and sign-in tokens; this token stays.
func (c *CLI) rotateTOTP(ctx context.Context, args []string) error {
	f := c.newFlags("account rotate-totp", accountUsage)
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
	p := c.prompter()
	pw, err := p.secret("password: ")
	if err != nil {
		return err
	}
	code, err := p.secret("code from your current authenticator: ")
	if err != nil {
		return err
	}
	res, err := cl.RotateTOTP(ctx, pw, code)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "Add the new authenticator to your app now; it will not be shown again. The old one keeps working until you confirm.")
	if err := identity.WriteEnrolment(c.Stdout, res.TOTPURI); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout)
	for try := 1; ; try++ {
		code, err := p.secret("code from the new authenticator: ")
		if err != nil {
			return err
		}
		done, err := cl.ConfirmRotateTOTP(ctx, code)
		if err == nil {
			fmt.Fprintln(c.Stdout, "Your authenticator was replaced. Your other sessions and sign-in tokens were ended; this token stays.")
			if note := api.IntegrationKeptNote(done.IntegrationTokensKept, "the Tokens page (sheerglass tokens)"); note != "" {
				fmt.Fprintln(c.Stdout, note)
			}
			return nil
		}
		var ae *api.Error
		if !errors.As(err, &ae) || ae.Status != http.StatusForbidden || try == confirmTries {
			return fmt.Errorf("%w (your old authenticator still works; run `sheerglass account rotate-totp` again)", err)
		}
		fmt.Fprintln(c.Stderr, "that code was refused; try the next one")
	}
}
