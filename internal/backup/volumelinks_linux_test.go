package backup

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// As root, a command on a volume never reaches through a link inside the
// volume: a read of a file through one fails and gives nothing of it, a
// write through one lands nowhere, a read-only command writes nothing, and
// links are still read and made as links. Each stands for the step of a
// walk where a container swapped a directory for a link to the host. With
// rsync and restic installed, their reads and writes are checked too. The
// mount it takes is the command's alone. (scripts/test-as-root.sh)
func TestVolumeToolsNeverFollowALinkInTheVolume(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: run scripts/test-as-root.sh")
	}
	ctx := context.Background()
	base := t.TempDir()
	outside := filepath.Join(base, "host")
	vol := filepath.Join(base, "volumes", "o", "app", "media")
	for _, d := range []string{outside, vol} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const secret = "the host's own file"
	if err := os.WriteFile(filepath.Join(outside, "shadow"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(vol, "d")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(vol, "d", "shadow")); err != nil || string(b) != secret {
		t.Fatalf("the link does not lead out without the guard (%q, %v): the test proves nothing", b, err)
	}
	sh := "/bin/sh"

	// A read through the link.
	var out bytes.Buffer
	err := ExecRunner{Path: "cat"}.Run(ctx, Cmd{Args: []string{filepath.Join(vol, "d", "shadow")}, Stdout: &out, Volume: vol})
	if err == nil || strings.Contains(out.String(), secret) {
		t.Errorf("a read through a link in the volume: %v, %q", err, out.String())
	}

	// A write through the link, beside writes in the volume and a new link.
	script := `echo planted > "$0/d/planted"; ln -s /etc "$0/made"; echo kept > "$0/kept"`
	if err := (ExecRunner{Path: sh}).Run(ctx, Cmd{Args: []string{"-c", script, vol}, Volume: vol, VolumeWrite: true}); err != nil {
		t.Fatalf("writes in the volume: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "planted")); err == nil {
		t.Error("a write through a link in the volume landed outside it")
	}
	if b, err := os.ReadFile(filepath.Join(vol, "kept")); err != nil || string(b) != "kept\n" {
		t.Errorf("a write in the volume: %q, %v", b, err)
	}
	if to, err := os.Readlink(filepath.Join(vol, "made")); err != nil || to != "/etc" {
		t.Errorf("a link made in the volume: %q, %v", to, err)
	}

	// Read-only for a read.
	if err := (ExecRunner{Path: sh}).Run(ctx, Cmd{Args: []string{"-c", `echo x > "$0/ro"`, vol}, Volume: vol}); err == nil {
		t.Error("a read-only command wrote in the volume")
	}
	if _, err := os.Lstat(filepath.Join(vol, "ro")); err == nil {
		t.Error("a read-only command left a file in the volume")
	}

	// The mount is the command's own.
	if b, err := os.ReadFile("/proc/self/mountinfo"); err != nil || strings.Contains(string(b), " "+vol+" ") {
		t.Errorf("the volume's mount is seen outside its command (%v)", err)
	}

	t.Run("rsync", func(t *testing.T) {
		rsync, err := exec.LookPath("rsync")
		if err != nil {
			t.Skip("no rsync")
		}
		src := filepath.Join(base, "src")
		if err := os.MkdirAll(src, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "imported"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		err = ExecRunner{Path: rsync}.Run(ctx, Cmd{Args: []string{"-aHAX", "--numeric-ids", "--", src + "/", filepath.Join(vol, "d") + "/"},
			Volume: vol, VolumeWrite: true})
		if _, serr := os.Lstat(filepath.Join(outside, "imported")); serr == nil {
			t.Errorf("rsync wrote through a link in the volume (%v)", err)
		}
		// Into the volume itself it copies, and keeps the links as links.
		if err := (ExecRunner{Path: rsync}).Run(ctx, Cmd{Args: []string{"-aHAX", "--numeric-ids", "--", src + "/", vol + "/"},
			Volume: vol, VolumeWrite: true}); err != nil {
			t.Fatalf("rsync into the volume: %v", err)
		}
		if _, err := os.Stat(filepath.Join(vol, "imported")); err != nil {
			t.Errorf("rsync into the volume: %v", err)
		}
	})

	t.Run("restic", func(t *testing.T) {
		restic, err := exec.LookPath(cmp.Or(os.Getenv("RESTIC"), "restic"))
		if err != nil {
			t.Skip("no restic")
		}
		env := map[string]string{"RESTIC_REPOSITORY": filepath.Join(base, "repo"), "RESTIC_PASSWORD": "pw",
			"RESTIC_CACHE_DIR": filepath.Join(base, "cache")}
		r := ExecRunner{Path: restic}
		if err := r.Run(ctx, Cmd{Args: []string{"init"}, Env: env}); err != nil {
			t.Fatal(err)
		}
		// The file behind the link, asked for by its path through it.
		_ = r.Run(ctx, Cmd{Args: []string{"backup", "--tag", "through", filepath.Join(vol, "d", "shadow")}, Env: env, Volume: vol})
		// The volume, whose link is kept as a link.
		if err := r.Run(ctx, Cmd{Args: []string{"backup", "--tag", "whole", vol}, Env: env, Volume: vol}); err != nil {
			t.Fatalf("restic backup of the volume: %v", err)
		}
		var all bytes.Buffer
		if err := r.Run(ctx, Cmd{Args: []string{"ls", "--json", "latest", "--tag", "whole"}, Env: env, Stdout: &all}); err != nil {
			t.Fatal(err)
		}
		link := false
		for _, line := range strings.Split(all.String(), "\n") {
			var n struct{ Path, Type string }
			if json.Unmarshal([]byte(line), &n) == nil && n.Path == filepath.Join(vol, "d") {
				link = n.Type == "symlink"
			}
			if strings.Contains(line, "shadow") {
				t.Errorf("the volume's snapshot holds the host's file: %s", line)
			}
		}
		if !link {
			t.Errorf("the volume's link is not in its snapshot as a link:\n%s", all.String())
		}
		var dump bytes.Buffer
		_ = r.Run(ctx, Cmd{Args: []string{"dump", "--tag", "through", "latest", filepath.Join(vol, "d", "shadow")}, Env: env, Stdout: &dump})
		if strings.Contains(dump.String(), secret) {
			t.Error("restic read the host's file through a link in the volume")
		}
	})
}
