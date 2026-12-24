package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"
)

// Config is the CLI's config file.
type Config struct {
	// Server is the control plane URL, e.g. "https://100.64.0.1:7700".
	Server string `yaml:"server"`
	// InsecureHTTP is --insecure-http: plain http:// to an address that is
	// not this machine's, with a warning. Never read from or saved to the
	// file: it is asked for on each command.
	InsecureHTTP bool `yaml:"-"`
	// TokenFile holds the API token: one `sheerglass login` writes, or
	// an owner or integration token.
	TokenFile string `yaml:"token_file"`
	// ServerPins are the pins ("sha256:...", from `sheerglassd tls
	// fingerprint`) of the server's key. An https:// server is trusted only
	// through them (any one; list the old and the new during `sheerglassd
	// tls rotate`), never the system roots. `login --pin` adds one.
	ServerPins []string `yaml:"server_pins"`
	// SelfUpdate is what happens when this program is older than the
	// server: remind (the default, ""), auto or off.
	SelfUpdate string `yaml:"self_update"`
}

// DefaultConfigPath is cli.yaml under the user config directory:
// ~/.config/sheerglass/cli.yaml on Linux, %AppData%\sheerglass\cli.yaml on
// Windows.
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("config: %w", err)
	}
	return filepath.Join(dir, "sheerglass", "cli.yaml"), nil
}

// loadConfig reads path; a missing file is an empty config.
func loadConfig(path string) (Config, error) {
	var cfg Config
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("config %s: %w", path, err)
	}
	if !slices.Contains([]string{"", selfRemind, selfAuto, selfOff}, cfg.SelfUpdate) {
		return cfg, fmt.Errorf("config %s: self_update: want remind, auto or off", path)
	}
	return cfg, nil
}

// writeToken replaces the token file's content with token, mode 0600,
// through a temporary file in the same directory (made 0700 if missing).
// Errors name the file, never the token.
func writeToken(path, token string) error { return writeTokenContent(path, token) }

// writeTokenContent is writeToken for any content of a token file.
func writeTokenContent(path, token string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return fmt.Errorf("token file: %w", err)
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return fmt.Errorf("token file %s: %w", path, err)
	}
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		return fmt.Errorf("token file %s: write failed", path)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("token file %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("token file %s: %w", path, err)
	}
	ok = true
	return os.Chmod(path, 0o600)
}

// addServerPin adds pin to server_pins in the config file at path, keeping
// the rest of the file (comments included) as it is, and does nothing when it
// is listed already. The file is replaced through a temporary one, mode 0600.
func addServerPin(path, pin string) error {
	var doc yaml.Node
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("config: %w", err)
	default:
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("config %s: %w", path, err)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("config %s: not a mapping", path)
	}
	var seq *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "server_pins" {
			seq = root.Content[i+1]
		}
	}
	if seq == nil {
		seq = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "server_pins"}, seq)
	}
	if seq.Kind != yaml.SequenceNode {
		return fmt.Errorf("config %s: server_pins is not a list", path)
	}
	for _, n := range seq.Content {
		if n.Value == pin {
			return nil
		}
	}
	seq.Style = 0
	seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: pin})
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}
	enc.Close()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cli-*")
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("config %s: write failed", path)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("config %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("config %s: %w", path, err)
	}
	return os.Chmod(path, 0o600)
}
