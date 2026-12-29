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
	"time"

	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
)

const (
	loginUsage        = "login [--org slug] [--confirm] [--pin sha256:...] | login --agent [--org slug] [--scope S ...] [--app A ...]"
	orgUsage          = "org use <slug>"
	acceptInviteUsage = "accept-invite <code> [--pin sha256:...]"
	// confirmTries is how many codes accept-invite asks for.
	confirmTries = 3
)

// errSignInRefused is the CLI's word for the server's uniform 401.
var errSignInRefused = errors.New("sign-in refused: wrong account name, password or code, or too many attempts " +
	"from this address (20 failures refuse it for 15 minutes; failures never lock an account, they make its answers wait), " +
	"or 10 wrong codes from this address after this account's right password (they refuse its codes from here for 15 minutes; " +
	"its operators are told that the password is known, so change it with `sheerglass account password`)")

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
func (c *CLI) signedIn(res api.SignInResponse, cfg Config) error {
	tokenFile := cfg.TokenFile
	if err := writeToken(tokenFile, res.Token); err != nil {
		return err
	}
	c.rememberSignIn(context.Background(), cfg, res.Org.ID, res.Org.Slug)
	if res.Org.ID == "" {
		fmt.Fprintf(c.Stdout, "signed in as %s to the platform (an operator of no organisation: only `sheerglass platform` "+
			"and `invite --platform` work) until %s; token written to %s\n", res.Account, when(res.ExpiresAt), tokenFile)
		return nil
	}
	fmt.Fprintf(c.Stdout, "signed in as %s to %s (%s) until %s; token written to %s\n",
		res.Account, res.Org.Slug, res.Org.Name, when(res.ExpiresAt), tokenFile)
	c.otherOrgs(res)
	return nil
}

// otherOrgs names the account's organisations but res's, to switch to.
func (c *CLI) otherOrgs(res api.SignInResponse) {
	var others []string
	for _, o := range res.Orgs {
		if o.ID != res.Org.ID {
			others = append(others, o.Slug)
		}
	}
	if len(others) > 0 {
		fmt.Fprintf(c.Stdout, "your other organisations: %s (sheerglass org use <slug>)\n", strings.Join(others, ", "))
	}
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
	agent := f.Bool("agent", false, "sign in as an agent: a person approves a code in the browser (needs the public address as the server)")
	var scopes, apps listFlags
	f.Var(&scopes, "scope", "with --agent: a scope to ask for (read, deploy, write, secrets, db.read, admin; repeatable; default read)")
	f.Var(&apps, "app", "with --agent: limit the access asked for to this app (repeatable; default every app the person reaches)")
	f.addPinFlag()
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	if *agent {
		if *confirm {
			return errors.New("--agent and --confirm do not go together")
		}
		return c.loginAgent(ctx, f, *org, scopes, apps)
	}
	if len(scopes) > 0 {
		return errors.New("--scope is for --agent")
	}
	if len(apps) > 0 {
		return errors.New("--app is for --agent")
	}
	return c.signIn(ctx, f, *org, *confirm)
}

// loginAgent is the device flow for an agent (RFC 8628): it prints the
// address and code the person enters in a browser, polls until they
// decide, and writes the agent token file (access token, refresh token,
// expiry). The device code never leaves this function; nothing secret is
// printed. The organisation is chosen by the person on the approval page
// (org is only said to them here). apps, when any, are asked for as
// resources: the person may untick some, never add one, and the access is
// limited to the ones they keep.
func (c *CLI) loginAgent(ctx context.Context, f *flags, org string, scopes, apps []string) error {
	cfg, err := c.config(f)
	if err != nil {
		return err
	}
	if len(scopes) == 0 {
		scopes = []string{string(api.ScopeRead)}
	}
	if _, err := api.ParseScopes(scopes); err != nil {
		return err
	}
	cl, err := c.apiClient(cfg, "")
	if err != nil {
		return err
	}
	da, err := cl.StartDevice(ctx, strings.Join(scopes, " "), apps)
	if perr := c.savePinIfAnswered(f, err); perr != nil {
		return perr
	}
	if err != nil {
		return deviceErr(err)
	}
	fmt.Fprintf(c.Stdout, "Ask the person to open\n\n    %s\n\nand enter the code\n\n    %s\n\n", da.VerificationURI, da.UserCode)
	if org != "" {
		fmt.Fprintf(c.Stdout, "They should choose the organisation %s on that page.\n", org)
	}
	fmt.Fprintf(c.Stdout, "The code works for %d minutes. Waiting for approval...\n", max(da.ExpiresIn/60, 1))
	interval := time.Duration(da.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(da.ExpiresIn)*time.Second+time.Minute)
	defer cancel()
	for {
		if err := c.sleep(ctx, interval); err != nil {
			return errors.New("gave up waiting for the approval; nothing was written")
		}
		res, err := cl.PollDevice(ctx, da.DeviceCode)
		var oe *api.OAuthError
		switch {
		case err == nil:
			tf := tokenFile{Access: res.AccessToken, Refresh: res.RefreshToken, Expires: c.now().Add(time.Duration(res.ExpiresIn) * time.Second)}
			if tf.Access == "" || tf.Refresh == "" {
				return errors.New("the server sent no token")
			}
			if err := writeAgentToken(cfg.TokenFile, tf); err != nil {
				return err
			}
			fmt.Fprintf(c.Stdout, "approved: agent token written to %s; it lasts an hour and renews itself while the approval lasts\n", cfg.TokenFile)
			return nil
		case errors.As(err, &oe) && oe.Code == "authorization_pending":
		case errors.As(err, &oe) && oe.Code == "slow_down":
			interval += 5 * time.Second
		case errors.As(err, &oe) && oe.Code == "access_denied":
			return errors.New("the person denied the request; nothing was written")
		case errors.As(err, &oe) && oe.Code == "expired_token":
			return errors.New("the code expired before it was approved; run `sheerglass login --agent` again")
		default:
			return deviceErr(err)
		}
	}
}

// deviceErr words a refusal of the device endpoints for the person.
func deviceErr(err error) error {
	var oe *api.OAuthError
	if errors.As(err, &oe) {
		if oe.Code == "temporarily_unavailable" {
			wait := ""
			if oe.RetryAfter > 0 {
				wait = fmt.Sprintf(" in %d minutes", max(oe.RetryAfter/60, 1))
			}
			return fmt.Errorf("agent sign-in is busy or limited: try again%s", wait)
		}
		return fmt.Errorf("agent sign-in refused: %s", oe.Code)
	}
	return err
}

// orgUse signs in again for another organisation.
func (c *CLI) orgUse(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "use" {
		return unknownSub(args, errors.New("usage: sheerglass "+orgUsage))
	}
	f := c.newFlags("org use", orgUsage)
	pos, err := f.parse(args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	if done, err := c.switchOrg(ctx, f, pos[0]); done {
		return err
	}
	return c.signIn(ctx, f, pos[0], false)
}

// switchOrg moves the sign-in in the token file to the organisation slug,
// as the web UI's switcher does, and reports whether it is done (or was
// refused for good). A server that is older, a token that can't switch or a
// sign-in that ended leave it to signing in again, which it says.
func (c *CLI) switchOrg(ctx context.Context, f *flags, slug string) (bool, error) {
	cfg, err := c.config(f)
	if err != nil {
		return true, err
	}
	tf, err := readTokenFile(cfg.TokenFile)
	if err != nil || tf.Refresh != "" {
		return false, nil // not signed in, or an agent's token: sign in
	}
	cl, err := c.apiClient(cfg, tf.Access)
	if err != nil {
		return true, err
	}
	res, err := cl.SwitchOrg(ctx, slug)
	var ae *api.Error
	switch {
	case err == nil:
		if err := writeToken(cfg.TokenFile, res.Token); err != nil {
			return true, err
		}
		// As a sign-in does: else the memory of audit logs keeps the token
		// file on the old organisation, and the next look raises an alarm.
		c.rememberSignIn(ctx, cfg, res.Org.ID, res.Org.Slug)
		fmt.Fprintf(c.Stdout, "switched to %s (%s), signed in as %s until %s; token written to %s\n",
			res.Org.Slug, res.Org.Name, res.Account, when(res.ExpiresAt), cfg.TokenFile)
		c.otherOrgs(res)
		return true, nil
	case !errors.As(err, &ae):
		return true, err
	case ae.Status == http.StatusConflict:
		fmt.Fprintf(c.Stdout, "already signed in to %s\n", slug)
		return true, nil
	case ae.Code == api.CodeUnknownRoute:
		fmt.Fprintln(c.Stderr, "this server can't switch a sign-in (it is older than v0.19.0): sign in to "+slug+" instead")
	case ae.Status == http.StatusForbidden:
		fmt.Fprintln(c.Stderr, "this token can't switch organisation (only a sign-in's can, from sheerglass login): sign in to "+slug+" instead")
	case ae.Status == http.StatusUnauthorized:
		fmt.Fprintln(c.Stderr, "the sign-in has ended: sign in to "+slug+" again")
	default:
		return true, err
	}
	return false, nil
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
		return c.confirmCodes(ctx, cl, p, res.Account, pw, org, cfg)
	}
	return c.signedIn(res, cfg)
}

// confirmCodes asks for codes (confirmTries at most) until one confirms
// account's pending TOTP, then signs in.
func (c *CLI) confirmCodes(ctx context.Context, cl *api.Client, p *prompter, account, pw, org string, cfg Config) error {
	for try := 1; ; try++ {
		code, err := p.secret("authenticator code: ")
		if err != nil {
			return err
		}
		res, err := cl.ConfirmTOTP(ctx, api.SignInBody{Account: account, Password: pw, TOTP: code, Org: org})
		if err == nil {
			return c.signedIn(res, cfg)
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

// acceptInvite takes an invite code. Signed in (a token in the token
// file), the account joins the invite's organisation with its own token
// (POST /v1/account/join): nothing is asked. Otherwise it creates an
// account: it asks for a name and a password (twice), prints the TOTP URI
// once, then asks for a code from it, which confirms it and signs in.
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
	switch signedIn, err := hasToken(cfg.TokenFile); {
	case err != nil:
		return err
	case signedIn:
		return c.joinOrg(ctx, f, strings.TrimSpace(pos[0]))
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
	return c.confirmCodes(ctx, cl, p, name, pw, "", cfg)
}

// hasToken reports whether the token file holds a token: the CLI is signed
// in. A missing or empty file is not signed in.
func hasToken(path string) (bool, error) {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("token file: %w", err)
	}
	return strings.TrimSpace(string(b)) != "", nil
}

// joinOrg takes an organisation invite for the signed-in account, with its
// own token: the account joins the invite's organisation, keeping its
// others. An agent's token is refused by the server. The token stays the
// one it was, of its organisation; `org use` signs in to the new one.
func (c *CLI) joinOrg(ctx context.Context, f *flags, code string) error {
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	o, err := cl.JoinOrg(ctx, code)
	if perr := c.savePinIfAnswered(f, err); perr != nil {
		return perr
	}
	if err != nil {
		return fmt.Errorf("%w (signed in, accept-invite joins with your account; to create a new account instead, pass --token-file with a new file)", err)
	}
	fmt.Fprintf(c.Stdout, "You joined %s (%s). Sign in to it with `sheerglass org use %s`.\n", o.Name, o.Slug, o.Slug)
	return nil
}

const (
	accountPasswordUsage = "account password [--stdin] [--keep-grants]"
	accountUsage         = "account rotate-totp | " + accountPasswordUsage + " | " + accountEmailUsage
)

// account runs the commands on your own account.
func (c *CLI) account(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "email":
			return c.accountEmail(ctx, args[1:])
		case "password":
			return c.accountPassword(ctx, args[1:])
		case "rotate-totp":
			return c.rotateTOTP(ctx, args[1:])
		}
	}
	return unknownSub(args, errors.New("usage: sheerglass "+accountUsage))
}

// countOf is n with noun, in the plural unless n is 1.
func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// accountPassword changes your own password: it asks, never echoed and
// never as arguments, for the current password, a code from your
// authenticator and the new password twice; with --stdin it reads the
// current password, the code and the new password on three lines of
// stdin, for scripts. Your other sessions and sign-in tokens end; this
// token stays, and so do the tokens you created, which it says.
func (c *CLI) accountPassword(ctx context.Context, args []string) error {
	f := c.newFlags("account password", accountPasswordUsage)
	fromStdin := f.Bool("stdin", false, "read the current password, a code and the new password on three lines of stdin")
	keepGrants := f.Bool("keep-grants", false, "keep the access you granted agents (a change ends it otherwise)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	if !*fromStdin && !stdinIsTerminal(c.Stdin) {
		return errors.New("stdin is not a terminal: pass --stdin and send the current password, a code from your authenticator and the new password on three lines")
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	var body api.ChangePasswordBody
	if *fromStdin {
		in := bufio.NewReader(c.Stdin)
		for _, v := range []struct {
			to   *string
			what string
		}{{&body.Password, "the current password"}, {&body.TOTP, "the code"}, {&body.NewPassword, "the new password"}} {
			line, err := in.ReadString('\n')
			if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
				return fmt.Errorf("read %s: no line for it on stdin (three lines: the current password, a code, the new password)", v.what)
			}
			*v.to = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		}
		if rest, _ := in.ReadString('\n'); rest != "" {
			return errors.New("more than three lines on stdin (the current password, a code, the new password); nothing was sent")
		}
	} else {
		p := c.prompter()
		if body.Password, err = p.secret("current password: "); err != nil {
			return err
		}
		if body.TOTP, err = p.secret("code from your authenticator: "); err != nil {
			return err
		}
		if body.NewPassword, err = p.secret("new password: "); err != nil {
			return err
		}
		again, err := p.secret("new password again: ")
		if err != nil {
			return err
		}
		if again != body.NewPassword {
			return errors.New("the two new passwords differ; nothing was changed")
		}
	}
	body.TOTP = strings.TrimSpace(body.TOTP)
	if !sixDigits(body.TOTP) {
		return errors.New("the code is the 6 digits your authenticator shows now (with --stdin, the second line); nothing was sent")
	}
	body.KeepGrants = *keepGrants
	res, err := cl.ChangePassword(ctx, body)
	if err != nil {
		var ae *api.Error
		if errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 {
			return fmt.Errorf("%w (nothing was changed)", err)
		}
		return err
	}
	fmt.Fprintf(c.Stdout, "Your password was changed. Your other sessions and sign-in tokens were ended (%s, %s); this token stays.\n",
		countOf(res.SessionsEnded, "session"), countOf(res.SignInTokensEnded, "sign-in token"))
	switch {
	case *keepGrants:
		fmt.Fprintf(c.Stdout, "Agents you granted access keep it (%s).\n", countOf(res.GrantsKept, "grant"))
	case len(res.GrantsEnded) == 0:
		fmt.Fprintln(c.Stdout, "No agent had access to end.")
	default:
		names := make([]string, len(res.GrantsEnded))
		for i, g := range res.GrantsEnded {
			names[i] = g.Agent + " in " + g.Org
		}
		fmt.Fprintf(c.Stdout, "Ended the access of %s; an agent asks you again for access.\n", strings.Join(names, ", "))
	}
	if res.Note != "" {
		fmt.Fprintln(c.Stdout, res.Note)
	}
	return nil
}

// sixDigits reports whether code is six ASCII digits, as an authenticator
// shows.
func sixDigits(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// rotateTOTP replaces your authenticator: it asks for your password and a
// code from the current one, prints the new seed once, and asks for a code
// from it (confirmTries times). Until a code is accepted the old
// authenticator keeps working. A confirmed replacement ends your other
// sessions and sign-in tokens; this token stays.
func (c *CLI) rotateTOTP(ctx context.Context, args []string) error {
	f := c.newFlags("account rotate-totp", "account rotate-totp")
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
