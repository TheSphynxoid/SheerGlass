package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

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
