package api

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

func targetNames(j model.BackupJob) string {
	var names []string
	for _, t := range j.Targets {
		names = append(names, t.Name)
	}
	return strings.Join(names, ",")
}

// backup.offbox_default copies every resource whose spec names no
// backup.offbox off the box too; saving it replans the deployed apps' jobs.
func TestOffboxDefaultCopiesAppBackupsOffTheBox(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	jobs := func() (db, media model.BackupJob) {
		t.Helper()
		a, _ := storedAssignment(t, f)
		db, ok1 := jobOf(a, "db")
		media, ok2 := jobOf(a, "media")
		if !ok1 || !ok2 {
			t.Fatalf("jobs missing: %+v", a.Backups)
		}
		return db, media
	}
	if db, media := jobs(); targetNames(db) != "local" || targetNames(media) != "local" {
		t.Fatalf("before: db %s, media %s", targetNames(db), targetNames(media))
	}

	res := mustSaveSettings(t, f, map[string]any{"backup.offbox_default": "b2"}, false)
	db, media := jobs()
	if targetNames(db) != "local,b2" || targetNames(media) != "local,b2" {
		t.Fatalf("with the default: db %s, media %s (effects %q)", targetNames(db), targetNames(media), res.Effects)
	}
	if b2 := db.Targets[1]; b2.Repo != "rest:https://backup.example.com/bucket" || b2.Password != b2Password || !b2.Offbox {
		t.Errorf("b2 target %+v", b2)
	}
	noSecretsIn(t, f, res)

	// A spec's own backup.offbox still wins, and backup.off still stops it.
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      off: true\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	if _, media := jobs(); len(media.Targets) != 0 || !media.Off {
		t.Errorf("an app with backup.off: media %+v", media)
	}

	for _, c := range []struct{ value, want string }{
		{"nas", "not an off-box target"},
		{"nope", "not one of backup.targets"},
		{"Bad Name", "target name"},
	} {
		if _, err := saveSettings(t, f, map[string]any{"backup.offbox_default": c.value}, false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("backup.offbox_default=%s: %v, want %q", c.value, err, c.want)
		}
	}

	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"backup.offbox_default": ""}, false)
	if db, _ := jobs(); targetNames(db) != "local" {
		t.Errorf("after clearing it: db %s", targetNames(db))
	}
}

// A default target without its password set is left out, as a spec's own
// off-box target would be refused at deploy.
func TestOffboxDefaultWithoutPasswordStaysLocal(t *testing.T) {
	conf := b2Conf
	conf.Targets = append(conf.Targets[:0:0], conf.Targets...)
	conf.Targets[1].Offbox = true // nas, whose password is not set
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"backup.offbox_default": "nas"}, false)
	a, _ := storedAssignment(t, f)
	if db, _ := jobOf(a, "db"); targetNames(db) != "local" {
		t.Errorf("db %s", targetNames(db))
	}
}
