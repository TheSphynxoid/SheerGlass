package backup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// tools answers ssh -G and rclone config dump as the node's own would.
func tools(ssh map[string]string, rclone string) func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "ssh" && len(args) >= 3 && args[0] == "-G" && args[len(args)-2] == "--":
			alias := args[len(args)-1]
			if out, ok := ssh[alias]; ok {
				return []byte(out), nil
			}
			return []byte("hostname " + alias + "\nport 22\n"), nil
		case name == "rclone" && slices.Equal(args, []string{"config", "dump"}):
			return []byte(rclone), nil
		}
		return nil, errors.New("no such program")
	}
}

const rcloneDump = `{
 "offsite": {"type": "sftp", "host": "files.example.net", "user": "u", "pass": "s3cr3t-obscured"},
 "dav": {"type": "webdav", "url": "https://dav.example.net/remote.php", "pass": "s3cr3t-obscured"},
 "minio": {"type": "s3", "provider": "Minio", "endpoint": "http://10.99.0.4:9000", "secret_access_key": "s3cr3t"},
 "aws": {"type": "s3", "provider": "AWS"},
 "vault": {"type": "crypt", "remote": "offsite:sealed", "password": "s3cr3t-obscured"},
 "loop": {"type": "alias", "remote": "loop:x"},
 "disk": {"type": "local"},
 "gdrive": {"type": "drive", "token": "{\"access_token\":\"s3cr3t\"}"}
}`

// The host behind an sftp host alias is what ssh's own config makes of it
// (ssh -G), and behind an rclone remote what rclone's config names, through
// a crypt or alias remote too. One that can't be told says why, and one the
// node's agent.yaml names (backup_hosts) is told so. Nothing of a tool's
// config is said but the host.
func TestHostsBehindAliasesAndRemotes(t *testing.T) {
	h := RepoHosts{
		Getenv: func(string) string { return "" },
		Output: tools(map[string]string{
			"backupbox": "user root\nhostname 10.50.0.9\nport 2222\n",
			"hidden":    "hostname hidden\nproxycommand ssh -W %h:%p jump\n",
			"jumped":    "hostname inner.lan\nproxyjump bastion.example.net\n",
		}, rcloneDump),
		Declared: map[string]string{"gdrive": "www.googleapis.com", "hidden": "relay.example.net"},
	}
	ctx := context.Background()
	for repo, want := range map[string]string{
		"sftp:backupbox:/srv/restic":       "10.50.0.9",
		"sftp:u@backupbox:/srv/restic":     "10.50.0.9",
		"sftp:u@far.lan:/srv":              "far.lan",
		"sftp:hidden:/srv":                 "relay.example.net", // declared
		"rclone:offsite:restic":            "files.example.net",
		"rclone:dav:restic":                "dav.example.net",
		"rclone:minio:bucket/restic":       "10.99.0.4",
		"rclone:vault:restic":              "files.example.net",
		"rclone:disk:/mnt/backup":          "",
		"rclone:gdrive:restic":             "www.googleapis.com", // declared
		"rest:https://backup.example.net/": "backup.example.net",
	} {
		got, known, why := h.Host(ctx, repo)
		if !known || got != want {
			t.Errorf("%s: %q, known %v (%s), want %q", repo, got, known, why, want)
		}
	}
	for repo, wantWhy := range map[string]string{
		"sftp:jumped:/srv":      "ProxyJump",
		"rclone:aws:bucket":     "endpoint",
		"rclone:loop:x":         "remote",
		"rclone:nowhere:x":      "rclone's config",
		"rclone::s3,x=y:bucket": "rclone",
		"sftp:-oProxyCommand=x": "",
	} {
		got, known, why := h.Host(ctx, repo)
		if known {
			t.Errorf("%s: told %q, want it unknown", repo, got)
			continue
		}
		if !strings.Contains(why, wantWhy) || !strings.Contains(why, "backup_hosts") {
			t.Errorf("%s: why %q, want it to name %q and backup_hosts", repo, why, wantWhy)
		}
		if strings.Contains(why, "s3cr3t") {
			t.Errorf("%s: why %q holds a secret of the tool's config", repo, why)
		}
	}
}

// When ssh -G can't say where an alias goes (it fails, or runs out of time),
// the host is not known: the alias's own name is never taken for it.
func TestAliasIsNotTheHostWhenSSHCantSay(t *testing.T) {
	for why, err := range map[string]error{
		"fails":     errors.New("exit status 255"),
		"times out": context.DeadlineExceeded,
	} {
		h := RepoHosts{
			Getenv: func(string) string { return "" },
			Output: func(context.Context, string, ...string) ([]byte, error) { return nil, err },
		}
		host, known, reason := h.Host(context.Background(), "sftp:backupbox:/srv/restic")
		if known || host != "" {
			t.Errorf("ssh -G %s: host %q, known %v", why, host, known)
		}
		if !strings.Contains(reason, "ssh") || !strings.Contains(reason, "backup_hosts") {
			t.Errorf("ssh -G %s: reason %q", why, reason)
		}
	}
}

// ssh -G is asked with the repository's user and port (-l, -p), as restic's
// ssh is run with them: a Match user block of root's ssh config sends the
// alias where it sends restic. A user or a port that isn't plain is never
// passed, and the host is then not known.
func TestSSHIsAskedWithTheRepositorysUserAndPort(t *testing.T) {
	var asked [][]string
	h := RepoHosts{
		Getenv: func(string) string { return "" },
		Output: func(_ context.Context, name string, args ...string) ([]byte, error) {
			asked = append(asked, slices.Clone(args))
			host := "public.example.net"
			if slices.Contains(args, "-l") && args[slices.Index(args, "-l")+1] == "backup" {
				host = "10.50.0.9" // Match user backup
			}
			return []byte("hostname " + host + "\nport 22\n"), nil
		},
	}
	ctx := context.Background()
	for repo, want := range map[string]struct {
		host string
		args []string
	}{
		"sftp:backup@offsite:/srv/restic":      {"10.50.0.9", []string{"-G", "-l", "backup", "--", "offsite"}},
		"sftp://backup@offsite:2222//srv":      {"10.50.0.9", []string{"-G", "-l", "backup", "-p", "2222", "--", "offsite"}},
		"sftp://backup:pw@offsite:2222//srv":   {"10.50.0.9", []string{"-G", "-l", "backup", "-p", "2222", "--", "offsite"}},
		"sftp://offsite:2222//srv":             {"public.example.net", []string{"-G", "-p", "2222", "--", "offsite"}},
		"sftp:offsite:/srv/restic":             {"public.example.net", []string{"-G", "--", "offsite"}},
		"sftp:other@backup@offsite:/srv":       {"", nil},
		"sftp://-oProxyCommand=x@offsite//srv": {"", nil},
	} {
		asked = nil
		got, known, why := h.Host(ctx, repo)
		if want.args == nil {
			if known || len(asked) > 0 {
				t.Errorf("%s: told %q after asking ssh %q, want it unknown and ssh not asked", repo, got, asked)
			} else if !strings.Contains(why, "backup_hosts") {
				t.Errorf("%s: why %q", repo, why)
			}
			continue
		}
		if !known || got != want.host || len(asked) != 1 || !slices.Equal(asked[0], want.args) {
			t.Errorf("%s: %q (known %v, %s) after asking ssh %q, want %q after %q", repo, got, known, why, asked, want.host, want.args)
		}
		if strings.Contains(strings.Join(asked[0], " "), "pw") {
			t.Errorf("%s: the password reached ssh's arguments: %q", repo, asked[0])
		}
	}
}
