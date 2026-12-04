package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the CLI's config file.
type Config struct {
	// Server is the control plane URL, e.g. "http://100.64.0.1:7700".
	Server string `yaml:"server"`
	// TokenFile holds the owner token.
	TokenFile string `yaml:"token_file"`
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
	return cfg, nil
}

// readToken reads the owner token from path; errors name the file, never
// its content.
func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("owner token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("owner token file %s is empty", path)
	}
	return token, nil
}
