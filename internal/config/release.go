package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// Release config defaults and box paths.
const (
	DefaultReleaseFile   = "/etc/sheerglass/release.yaml"
	DefaultReleaseToken  = "/etc/sheerglass/release.token"
	DefaultReleaseAPIURL = "https://api.github.com"
)

// Release is the box's release.yaml: where it fetches signed releases from
// and the root keys that must sign them. Only root reads it (the update
// units); changing root_keys is a deliberate operator step.
type Release struct {
	Repo     string   `yaml:"repo"`
	APIURL   string   `yaml:"api_url"`
	RootKeys []string `yaml:"root_keys"`
	// TokenFile names a root-only file holding a GitHub token, needed only
	// while the repository is private. Never the token itself.
	TokenFile string `yaml:"token_file"`
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// LoadRelease reads release.yaml. Unknown keys are refused, as are a
// missing or invalid root key list; repo defaults to release.DefaultRepo
// and api_url to DefaultReleaseAPIURL, which must be https (http only for
// a loopback host).
func LoadRelease(path string) (*Release, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read release config: %w", err)
	}
	var r Release
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("release config %s: %s", path, yamlProblem(err))
	}
	if r.Repo == "" {
		r.Repo = release.DefaultRepo
	}
	if r.APIURL == "" {
		r.APIURL = DefaultReleaseAPIURL
	}
	if !validRepo(r.Repo) {
		return nil, fmt.Errorf("release config %s: repo must be owner/name", path)
	}
	if err := checkAPIURL(r.APIURL); err != nil {
		return nil, fmt.Errorf("release config %s: api_url %w", path, err)
	}
	if r.TokenFile != "" && !isAbsPath(r.TokenFile) {
		return nil, fmt.Errorf("release config %s: token_file must be an absolute path", path)
	}
	if _, err := r.Keys(); err != nil {
		return nil, fmt.Errorf("release config %s: %w", path, err)
	}
	return &r, nil
}

func validRepo(repo string) bool {
	if !repoRe.MatchString(repo) {
		return false
	}
	owner, name, _ := strings.Cut(repo, "/")
	for _, part := range []string{owner, name} {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

var yamlLineRe = regexp.MustCompile(`line (\d+)`)

// yamlProblem describes a YAML error without its text: yaml.v3 quotes
// part of the offending value (or the unknown key), which could be a token
// pasted into the wrong place. Only the kind and the line are kept.
func yamlProblem(err error) string {
	line := ""
	if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
		line = " at line " + m[1]
	}
	var te *yaml.TypeError
	if errors.As(err, &te) {
		for _, e := range te.Errors {
			if strings.Contains(e, " not found in type ") {
				return "unknown key" + line + " (the keys are repo, api_url, root_keys and token_file)"
			}
		}
		return "a value of the wrong type" + line
	}
	return "invalid YAML" + line
}

// Keys decodes root_keys. At least one key is required, and each entry must
// be exactly one standard-base64 ed25519 public key.
func (r *Release) Keys() ([]ed25519.PublicKey, error) {
	if len(r.RootKeys) == 0 {
		return nil, errors.New("root_keys is empty: a box must pin at least one root key")
	}
	keys := make([]ed25519.PublicKey, 0, len(r.RootKeys))
	for i, k := range r.RootKeys {
		raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(k))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("root_keys entry %d is not a base64 ed25519 public key", i+1)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}

// checkAPIURL applies release.Source's rule: https, or http only for a
// loopback host. Its errors never carry the URL (it could hold a password).
func checkAPIURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("is not a valid URL")
	}
	if u.User != nil {
		return errors.New("must not carry a user or password (use token_file)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return errors.New("must be https unless the host is loopback")
		}
	default:
		return errors.New("must be https unless the host is loopback")
	}
	return nil
}

// DefaultReleaseYAML is the release.yaml `sheerglassd release-config` and
// `sheerglassd upgrade` write when the box has none: the default repo and
// API, and the root keys built into this binary.
func DefaultReleaseYAML() ([]byte, error) {
	keys := release.DefaultRootKeys()
	if len(keys) == 0 {
		return nil, errors.New("this build has no root keys built in")
	}
	var b strings.Builder
	b.WriteString(`# SheerGlass releases: where this box fetches signed releases, and the root
# keys that must sign them (docs/install.md, Upgrading). Read by the root
# update units. Written by ` + "`sheerglassd release-config`" + ` when absent; never
# overwritten. Changing root_keys is a deliberate operator step.
`)
	fmt.Fprintf(&b, "repo: %s\napi_url: %s\nroot_keys:\n", release.DefaultRepo, DefaultReleaseAPIURL)
	for _, k := range keys {
		fmt.Fprintf(&b, "  - %s\n", release.EncodePublicKey(k))
	}
	b.WriteString(`# While the repository is private, the box needs a fine-grained GitHub
# token with read access to the repository's contents, in a root-only file
# (root, 0600). Uncomment the line below once the file is there:
# token_file: ` + DefaultReleaseToken + `
`)
	return []byte(b.String()), nil
}

// TokenWarnings receives ReadReleaseToken's warnings (standard error, so
// the journal, by default).
var TokenWarnings io.Writer = os.Stderr

// ReadReleaseToken reads the GitHub token from a root-only file: one line,
// surrounding whitespace trimmed. Errors name the file, never its content.
// On Linux a file not owned by root, or readable by its group or others,
// is read all the same, with a warning to TokenWarnings.
func ReadReleaseToken(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return "", fmt.Errorf("release token %s: %v", p, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		for _, w := range tokenFileWarnings(fi) {
			fmt.Fprintf(TokenWarnings, "warning: release token %s %s\n", p, w)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", fmt.Errorf("release token %s: cannot be read", p)
	}
	tok := strings.TrimSpace(string(b))
	switch {
	case tok == "":
		return "", fmt.Errorf("release token %s is empty", p)
	case strings.ContainsAny(tok, " \t\r\n"):
		return "", fmt.Errorf("release token %s must hold the token alone, on one line", p)
	}
	return tok, nil
}
