package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A node of the box's is told what the control plane reaches beyond the
// box, the host of its own backup target, and nothing of its login, so
// that no pin there takes it.
func TestBoxNodeIsToldWhatTheControlPlaneReaches(t *testing.T) {
	conf := b2Conf
	conf.SelfTarget = "b2"
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Reach{{Host: "backup.example.com", What: "the control plane's backup target"}}
	if !slices.Equal(a.Reaches, want) {
		t.Errorf("reaches %+v, want %+v", a.Reaches, want)
	}
	b, _ := json.Marshal(a.Reaches)
	if strings.Contains(string(b), b2Password) || strings.Contains(string(b), "bucket") {
		t.Errorf("the reaches say more than the host: %s", b)
	}
}

// The control plane tells a box node the host its own backup target reaches
// as restic on the server would reach it: an sftp host alias through the
// server's ssh config (ssh -G), an rclone remote through the server's
// rclone config. Where neither can tell, the node is told it can't, with
// the reason: never the alias as if it were the host.
func TestControlPlaneTargetAliasIsResolvedOrToldUnknown(t *testing.T) {
	for _, c := range []struct {
		name, repo string
		tool       func(name string, args ...string) ([]byte, error) // nil: no tool asked
		host       string                                            // "" for unknown
	}{
		{"ssh alias resolved", "sftp:nas:/srv/restic", func(name string, args ...string) ([]byte, error) {
			if name != "ssh" || len(args) != 2 || args[0] != "-G" || args[1] != "nas" {
				return nil, errors.New("unexpected tool")
			}
			return []byte("user bk\nhostname 192.0.2.44\nport 22\n"), nil
		}, "192.0.2.44"},
		{"ssh can't say", "sftp:nas:/srv/restic", func(string, ...string) ([]byte, error) { return nil, errors.New("ssh: exit status 255") }, ""},
		{"no tool", "sftp:nas:/srv/restic", nil, ""},
		{"ssh through a jump host", "sftp:nas:/srv/restic", func(string, ...string) ([]byte, error) {
			return []byte("hostname 192.0.2.44\nproxyjump bastion\n"), nil
		}, ""},
		{"rclone remote resolved", "rclone:off:restic", func(name string, args ...string) ([]byte, error) {
			if name != "rclone" {
				return nil, errors.New("unexpected tool")
			}
			return []byte(`{"off":{"type":"sftp","host":"203.0.113.9","pass":"x"}}`), nil
		}, "203.0.113.9"},
		{"rclone remote unknown", "rclone:off:restic", func(string, ...string) ([]byte, error) { return []byte(`{}`), nil }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			conf := config.BackupConf{Schedule: "0 3 * * *", SelfTarget: "off", Targets: []config.TargetConf{
				{Name: "off", Repo: c.repo, PasswordSecret: "B2_RESTIC_PASSWORD", Offbox: true}}}
			f := newBackupFixture(t, conf)
			if c.tool != nil {
				f.srv.Service().toolOutput = func(_ context.Context, name string, args ...string) ([]byte, error) { return c.tool(name, args...) }
			}
			ctx := context.Background()
			if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
				t.Fatal(err)
			}
			a, err := f.node.Assignment(ctx, f.nodeID, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(a.Reaches) != 1 {
				t.Fatalf("reaches %+v, want one", a.Reaches)
			}
			r := a.Reaches[0]
			if r.Host != c.host {
				t.Errorf("host %q, want %q", r.Host, c.host)
			}
			if c.host == "" && (!strings.Contains(r.What, "can't be told") || strings.Contains(r.What, "agent.yaml")) {
				t.Errorf("what %q: want why the host can't be told, and the server's own remedy", r.What)
			}
			if strings.Contains(r.What, "x\"") || strings.Contains(r.What, b2Password) {
				t.Errorf("what %q says more than the host", r.What)
			}
		})
	}
}
