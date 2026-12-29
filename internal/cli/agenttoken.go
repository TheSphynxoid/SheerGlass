package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// An agent's token file is JSON, not a bare token (the first byte is
// `{`): the access token (one hour), the refresh token that renews it, and
// when the access token expires. Mode 0600, like any token file.

const (
	// renewWindow is how long before expiry the CLI renews.
	renewWindow = 60 * time.Second
	// lockWait is how long a command waits for another's refresh.
	lockWait = 2 * time.Minute
	// lockStep is how often it looks again.
	lockStep = 25 * time.Millisecond
	// refreshTimeout bounds one refresh request.
	refreshTimeout = 30 * time.Second
	// refreshTell is how long docs waits for it without a word.
	refreshTell = 2 * time.Second
)

// lockStale is how long a refresh lock may go untouched before it is taken
// as left behind by a process that died. The holder touches the lock every
// lockStale/4 while it works, and the refresh is bounded by refreshTimeout,
// well under lockStale, so a live lock is never stale. A variable so tests
// can shrink it.
var lockStale = 4 * refreshTimeout

// errAgentAccessEnded is what a refresh the server refuses (the grant was
// revoked, replaced or ended) tells the person to do.
var errAgentAccessEnded = errors.New("agent access ended (it was revoked, replaced or ran out): " +
	"run `sheerglass login --agent` again and have the person approve it")

// tokenFile is a token file's content: a plain token, or an agent's pair.
type tokenFile struct {
	Access  string
	Refresh string // "" for a plain token
	Expires time.Time
}

// agentFileJSON is the JSON an agent's token file holds.
type agentFileJSON struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func (t tokenFile) agent() bool { return t.Refresh != "" }

// needsRenewal: an agent's access token that expires within renewWindow
// (or has).
func (t tokenFile) needsRenewal(now time.Time) bool {
	return t.agent() && !now.Add(renewWindow).Before(t.Expires)
}

// notSignedIn is a token file that isn't there: nobody signed in with this
// configuration yet.
type notSignedIn struct {
	path string
	err  error
}

func (e notSignedIn) Error() string {
	return fmt.Sprintf("not signed in (there is no token at %s): sign in with `sheerglass login`, or take an invite with `sheerglass accept-invite <code>`", e.path)
}
func (e notSignedIn) Unwrap() error { return e.err }

// readTokenFile reads the token file at path: a JSON object (first byte
// `{`) is an agent's, anything else a plain token. Errors name the file,
// never its content.
func readTokenFile(path string) (tokenFile, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return tokenFile{}, notSignedIn{path, err}
	}
	if err != nil {
		return tokenFile{}, fmt.Errorf("owner token: %w", err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return tokenFile{}, fmt.Errorf("owner token file %s is empty", path)
	}
	if s[0] != '{' {
		return tokenFile{Access: s}, nil
	}
	var j agentFileJSON
	if err := json.Unmarshal([]byte(s), &j); err != nil || j.AccessToken == "" {
		return tokenFile{}, fmt.Errorf("token file %s is not a valid agent token file: run `sheerglass login --agent` again", path)
	}
	return tokenFile{Access: j.AccessToken, Refresh: j.RefreshToken, Expires: j.ExpiresAt}, nil
}

// writeAgentToken replaces the token file with an agent's JSON, atomically,
// mode 0600.
func writeAgentToken(path string, t tokenFile) error {
	b, err := json.Marshal(agentFileJSON{AccessToken: t.Access, RefreshToken: t.Refresh, ExpiresAt: t.Expires.UTC()})
	if err != nil {
		return err
	}
	return writeTokenContent(path, string(b))
}

// clock is the clock of the token refresh and its lock: clock.Real unless
// a test set c.clk.
func (c *CLI) clock() clock.Clock {
	if c.clk != nil {
		return c.clk
	}
	return clock.Real
}

// now is the CLI's time for token renewal and expiry: the CLI's clock.
func (c *CLI) now() time.Time {
	return c.clock().Now()
}

// sleep waits d, or until ctx ends.
func (c *CLI) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// lockTokenFile takes <path>.lock (created exclusively) and returns its
// release. The lock holds a random owner id and the holder refreshes its
// timestamp while it works; a lock untouched for lockStale is a dead
// process's: it is removed (if still the one checked) and the take retried.
// The release removes only this holder's lock. Waits up to lockWait.
//
// Staleness, the heartbeat, the wait and its deadline go by clk. The lock's
// age is clk.Now() less the file's mtime; the heartbeat stamps the mtime
// with clk.Now(). With clock.Real the OS stamps the new file; any other
// clock (a test's fake) stamps it with its own time, so the age is on one
// clock throughout.
func lockTokenFile(ctx context.Context, path string, clk clock.Clock) (func(), error) {
	lock := path + ".lock"
	var idb [16]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(idb[:])
	deadline := clk.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, werr := f.WriteString(id)
			f.Close()
			if werr != nil {
				removeLockIf(lock, id)
				return nil, fmt.Errorf("token file lock %s: %w", lock, werr)
			}
			if clk != clock.Real {
				now := clk.Now()
				os.Chtimes(lock, now, now)
			}
			stop := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				// A touch every lockStale/4: the timer is re-armed as it
				// fires, before the touch, so a slow touch does not stretch
				// the period (as with a ticker).
				t := clk.NewTimer(lockStale / 4)
				defer t.Stop()
				for {
					select {
					case <-stop:
						return
					case <-t.C():
						t.Reset(lockStale / 4)
						if lockOwner(lock) == id {
							now := clk.Now()
							os.Chtimes(lock, now, now)
						}
					}
				}
			}()
			var once sync.Once
			return func() {
				once.Do(func() {
					close(stop)
					<-done
					removeLockIf(lock, id)
				})
			}, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("token file lock %s: %w", lock, err)
		}
		if fi, err := os.Stat(lock); err == nil && clk.Now().Sub(fi.ModTime()) > lockStale {
			owner := lockOwner(lock)
			// Remove it only if it is still the lock that was checked: the
			// same owner and timestamp just before the removal.
			if fi2, err := os.Stat(lock); err == nil && fi2.ModTime().Equal(fi.ModTime()) && lockOwner(lock) == owner {
				os.Remove(lock)
			}
			continue
		}
		if clk.Now().After(deadline) {
			return nil, fmt.Errorf("token file lock %s: another sheerglass command is still renewing the token; remove the file if none is", lock)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-clk.After(lockStep):
		}
	}
}

// lockOwner is the owner id in a lock file ("" if it cannot be read).
func lockOwner(lock string) string {
	b, err := os.ReadFile(lock)
	if err != nil {
		return ""
	}
	return string(b)
}

// removeLockIf removes the lock only if it still holds id.
func removeLockIf(lock, id string) {
	if lockOwner(lock) == id {
		os.Remove(lock)
	}
}

// renewAgentToken renews the agent token in cfg's token file: it takes the
// lock, reads the file again (another command may have renewed it while it
// waited), and only if it still needs it exchanges the refresh token and
// writes the new pair. Never prints or returns a token in an error. It waits
// for the lock no longer than wait, or until ctx ends. Once the refresh token
// was sent, the exchange is never cut short, also when ctx ends: that could
// lose the new token while the old one is spent. With quick, the person is
// told when the server lets it wait.
func (c *CLI) renewAgentToken(ctx context.Context, cfg Config, wait time.Duration, quick bool) (tokenFile, error) {
	lctx := ctx
	if wait < lockWait { // lockTokenFile ends at lockWait by itself
		var lcancel context.CancelFunc
		lctx, lcancel = withLimit(ctx, c.clock(), wait)
		defer lcancel()
	}
	unlock, err := lockTokenFile(lctx, cfg.TokenFile, c.clock())
	if err != nil {
		return tokenFile{}, err
	}
	defer unlock()
	tf, err := readTokenFile(cfg.TokenFile)
	if err != nil {
		return tokenFile{}, err
	}
	if !tf.needsRenewal(c.now()) {
		return tf, nil
	}
	cl, err := c.apiClient(cfg, "")
	if err != nil {
		return tokenFile{}, err
	}
	rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), refreshTimeout)
	defer rcancel()
	ex := &exchange{next: cl.HTTP.Transport}
	hc := *cl.HTTP
	hc.Transport, cl.HTTP = ex, &hc
	answered := c.watchExchange(ctx, ex, rcancel, quick)
	res, err := cl.RefreshOAuth(rctx, tf.Refresh)
	answered()
	if err != nil {
		var oe *api.OAuthError
		if errors.As(err, &oe) && (oe.Code == "invalid_grant" || oe.Code == "invalid_client") {
			return tokenFile{}, errAgentAccessEnded
		}
		return tokenFile{}, fmt.Errorf("renewing the agent token: %w", err)
	}
	tf = tokenFile{Access: res.AccessToken, Refresh: res.RefreshToken, Expires: c.now().Add(time.Duration(res.ExpiresIn) * time.Second)}
	if tf.Refresh == "" || tf.Access == "" {
		return tokenFile{}, errors.New("renewing the agent token: the server sent no token")
	}
	if err := writeAgentToken(cfg.TokenFile, tf); err != nil {
		return tokenFile{}, err
	}
	return tf, nil
}

// watchExchange ends ex with cancel when ctx ends, if its token was not sent
// yet, and otherwise says what the command still waits for. With quick it also
// says so when the answer takes long. The caller calls answered once the
// exchange is over.
func (c *CLI) watchExchange(ctx context.Context, ex *exchange, cancel func(), quick bool) (answered func()) {
	var slow <-chan time.Time
	stopTimer := func() bool { return false }
	if quick {
		t := c.clock().NewTimer(refreshTell)
		slow, stopTimer = t.C(), t.Stop
	}
	over, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer stopTimer()
		interrupted := ctx.Done()
		for {
			select {
			case <-over:
				return
			case <-slow:
				slow = nil
				fmt.Fprintf(c.Stderr, "sheerglass: the agent's token is being renewed, and the server has not answered yet. This can take %v.\n", refreshTimeout)
			case <-interrupted:
				if ex.stop() {
					cancel()
					return
				}
				interrupted, slow = nil, nil
				fmt.Fprintf(c.Stderr, "sheerglass: the agent's token is being renewed. This ends once the new one is saved, or after %v.\n", refreshTimeout)
			}
		}
	}()
	return func() {
		close(over)
		<-done
	}
}
