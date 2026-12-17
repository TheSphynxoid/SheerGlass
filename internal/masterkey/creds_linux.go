package masterkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

// SystemCreds is this machine's systemd-creds.
var SystemCreds Creds = systemdCreds{}

type systemdCreds struct{}

func run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		// systemd's own words; they never hold the key, which goes by stdin
		// and stdout only.
		msg := bytes.TrimSpace(errb.Bytes())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		clear(out.Bytes())
		return nil, fmt.Errorf("%s %s: %v: %s", name, args[0], err, msg)
	}
	return out.Bytes(), nil
}

var versionRe = regexp.MustCompile(`(?m)^systemd (\d+)`)

func (systemdCreds) Version(ctx context.Context) (int, error) {
	out, err := run(ctx, nil, "systemctl", "--version")
	if err != nil {
		return 0, err
	}
	m := versionRe.FindSubmatch(out)
	if m == nil {
		return 0, errors.New("systemctl --version names no version")
	}
	return strconv.Atoi(string(m[1]))
}

func (systemdCreds) Encrypt(ctx context.Context, name string, plain []byte, out string) error {
	// --tpm2-pcrs= : bound to the TPM alone, no boot measurement.
	_, err := run(ctx, plain, "systemd-creds", "encrypt", "--with-key=tpm2", "--tpm2-pcrs=", "--name="+name, "-", out)
	return err
}

func (systemdCreds) Decrypt(ctx context.Context, name, path string) ([]byte, error) {
	return run(ctx, nil, "systemd-creds", "decrypt", "--name="+name, path, "-")
}

func (systemdCreds) HasTPM(ctx context.Context) TPMSupport {
	// It exits other than 0 unless it says yes; what it says is on stdout
	// either way.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "systemd-creds", "has-tpm2")
	cmd.Stdout = &out
	err := cmd.Run()
	t := ParseHasTPM(out.Bytes())
	t.OK = t.OK && err == nil
	return t
}
