package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// fakeRestic is a restic stand-in for a local repository directory: keys
// holds one password per line, snapshots one JSON object per line, and
// snap-<id>-<name> each snapshot's single file. It checks the password on
// every command but init, as restic does; it ignores filters, which the
// caller applies to the JSON again.
const fakeRestic = `#!/bin/sh
repo="$RESTIC_REPOSITORY"
ok() {
	if [ -f "$repo/keys" ] && grep -qxF -- "$RESTIC_PASSWORD" "$repo/keys"; then return 0; fi
	echo "Fatal: wrong password or no key found" >&2
	exit 12
}
cmd="$1"; shift
case "$cmd" in
init)
	[ -f "$repo/keys" ] && { echo "Fatal: config file already exists" >&2; exit 1; }
	mkdir -p "$repo" && printf '%s\n' "$RESTIC_PASSWORD" > "$repo/keys" && : > "$repo/snapshots" ;;
cat) ok ;;
key)
	ok
	[ "$1" = add ] && [ "$2" = --new-password-file ] || { echo "Fatal: bad key args" >&2; exit 2; }
	{ cat "$3"; echo; } >> "$repo/keys" ;;
backup)
	ok
	name="$3"; tags="$5"
	n=$(($(wc -l < "$repo/snapshots") + 1))
	id=$(printf '%08x%08x' "$n" "$n")
	cat > "$repo/snap-$id-$name"
	printf '{"id":"%s","short_id":"%s","time":"2026-12-12T03:%02d:00Z","paths":["/%s"],"tags":["%s"]}\n' \
		"$id" "$(echo "$id" | cut -c1-8)" "$n" "$name" "$(echo "$tags" | sed 's/,/","/g')" >> "$repo/snapshots" ;;
forget) ok ;;
stats) ok; echo '{"total_size":42}' ;;
snapshots) ok; printf '['; paste -sd, "$repo/snapshots"; printf ']\n' ;;
dump) ok; cat "$repo/snap-$1-$2" ;;
*) echo "Fatal: unknown command $cmd" >&2; exit 2 ;;
esac
`

var recoveryKeyRe = regexp.MustCompile(`(?m)^\s+([A-Z2-7]{4}(?:-[A-Z2-7]{1,4})+)\s*$`)

// restoreBox is a box directory with its config, whose restic is fakeRestic.
type restoreBox struct {
	dir, cfg, state string
}

func newRestoreBox(t *testing.T, restic string) restoreBox {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sheerglassd.yaml")
	state := filepath.Join(dir, "state")
	body := "listen: 127.0.0.1:7700\nstate_dir: " + filepath.ToSlash(state) + "\nrestic_path: " + filepath.ToSlash(restic) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return restoreBox{dir: dir, cfg: cfg, state: state}
}

func (b restoreBox) restore(t *testing.T, recovery string, args ...string) (string, error) {
	t.Helper()
	old, oldOut := stdin, promptOut
	stdin, promptOut = strings.NewReader(recovery+"\n"), &bytes.Buffer{}
	t.Cleanup(func() { stdin, promptOut = old, oldOut })
	var out bytes.Buffer
	err := run(append([]string{"restore", "-config", b.cfg}, args...), &out)
	return out.String(), err
}

const localSecret = "l0cal-p4ssword-in-the-vault"

// lostBox initialises a box, keeps a secret in its vault, backs its state
// up to repo the way serve does, and returns its recovery key.
func lostBox(t *testing.T, restic, repo, ownerPassword string) string {
	t.Helper()
	return lostBoxWith(t, restic, repo, ownerPassword, func(*store.Store) {})
}

// lostBoxWith is lostBox with change run on the state before its backup.
func lostBoxWith(t *testing.T, restic, repo, ownerPassword string, change func(*store.Store)) string {
	t.Helper()
	recovery, _ := lostBoxAt(t, restic, repo, ownerPassword, change)
	return recovery
}

// lostBoxAt is lostBoxWith, and the state folder of the box that was lost.
func lostBoxAt(t *testing.T, restic, repo, ownerPassword string, change func(*store.Store)) (recovery, state string) {
	t.Helper()
	b := newRestoreBox(t, restic)
	var out bytes.Buffer
	if err := run([]string{"init", "-config", b.cfg, "-invite-file", filepath.Join(b.dir, "invite"),
		"-box-token-file", filepath.Join(b.dir, "box.token")}, &out); err != nil {
		t.Fatal(err)
	}
	m := recoveryKeyRe.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no recovery key in init's output:\n%s", out.String())
	}
	master, err := secrets.ReadMasterKey(filepath.Join(b.state, masterKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(b.state, stateDB), store.Options{Master: master})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	vault := secrets.New(audit.New(st))
	if err := vault.Set(ctx, systemSettings(st, "default"), backup.PlatformApp, backup.LocalPasswordSecret, localSecret, "test"); err != nil {
		t.Fatal(err)
	}
	change(st)
	self := &backup.Self{Store: st, Restic: &backup.Restic{Runner: backup.ExecRunner{Path: restic}, DataRoot: b.state},
		TempDir: b.state, Master: master, Org: "default",
		Target: func(context.Context) (*model.BackupTarget, error) {
			return &model.BackupTarget{Name: "offsite", Repo: repo, Password: ownerPassword, Offbox: true}, nil
		},
		Record: func(context.Context, backup.Result) error { return nil }}
	if res, _ := self.Once(ctx); !res.OK {
		t.Fatalf("state backup = %+v", res)
	}
	return m[1], b.state
}

func writeFakeRestic(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake restic is a shell script")
	}
	p := filepath.Join(t.TempDir(), "restic")
	if err := os.WriteFile(p, []byte(fakeRestic), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// A box lost after a state backup comes back from that backup with the
// recovery key alone: the database, the master key, and a vault it opens.
func TestRestoreRebuildsALostBoxFromItsStateBackup(t *testing.T) {
	restic := writeFakeRestic(t)
	repo := filepath.Join(t.TempDir(), "repo")
	const ownerPassword = "0wner-ch0sen-self-target-p4ss"
	recovery := lostBox(t, restic, repo, ownerPassword)

	b := newRestoreBox(t, restic)
	out, err := b.restore(t, recovery, "-repo", repo)
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	for _, s := range []string{recovery, ownerPassword, localSecret} {
		if strings.Contains(out, s) {
			t.Fatalf("restore's output carries a secret:\n%s", out)
		}
	}
	if !strings.Contains(out, "decrypts the restored vault") || !strings.Contains(out, "sheerglass backup restore") {
		t.Errorf("output:\n%s", out)
	}
	master, err := secrets.ReadMasterKey(filepath.Join(b.state, masterKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := secrets.MasterKeyFromRecovery(recovery); !bytes.Equal(master, want) {
		t.Fatal("the master key is not the recovery key's")
	}
	st, err := store.Open(filepath.Join(b.state, stateDB), store.Options{Master: master})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, err := secrets.New(audit.New(st)).Resolve(context.Background(), systemSettings(st, "default"), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil || got != localSecret {
		t.Fatalf("restored vault: %q, %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(b.state, stateDB)); fi.Mode().Perm() != 0o600 {
		t.Errorf("restored database mode %v", fi.Mode().Perm())
	}

	// A second restore over the restored state is refused.
	if _, err := b.restore(t, recovery, "-repo", repo); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("restore over existing state: %v", err)
	}
}

func TestRestoreWithAnotherRecoveryKeyLeavesNothing(t *testing.T) {
	restic := writeFakeRestic(t)
	repo := filepath.Join(t.TempDir(), "repo")
	recovery := lostBox(t, restic, repo, "0wner-p4ss")
	other := lostBox(t, restic, filepath.Join(t.TempDir(), "repo2"), "0ther-p4ss")

	b := newRestoreBox(t, restic)
	_, err := b.restore(t, other, "-repo", repo)
	if err == nil || strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), "recovery key") {
		t.Fatalf("restore with another box's key: %v", err)
	}
	if es, _ := os.ReadDir(b.state); len(es) != 0 {
		t.Fatalf("files left after a failed restore: %v", es)
	}
	for _, bad := range []string{"", "not base32 !!", recovery[:10]} {
		if _, err := b.restore(t, bad, "-repo", repo); err == nil {
			t.Errorf("recovery key %q accepted", bad)
		}
	}
	if _, err := b.restore(t, recovery); err == nil || !strings.Contains(err.Error(), "--repo") {
		t.Errorf("restore without --repo: %v", err)
	}
	if _, err := b.restore(t, recovery, "-repo", repo, "-snapshot", "latest"); err == nil {
		t.Error("--snapshot latest accepted (the newest is the default)")
	}
	if out, err := b.restore(t, recovery, "-repo", repo); err != nil {
		t.Fatalf("restore with the right key after failures: %v\n%s", err, out)
	}
}

// A repository whose state backups ran only before the recovery key
// existed opens with the self target's own password.
func TestRestoreWithTheRepositoryPassword(t *testing.T) {
	restic := writeFakeRestic(t)
	repo := filepath.Join(t.TempDir(), "repo")
	const ownerPassword = "0wner-p4ss-kept-with-the-key"
	recovery := lostBox(t, restic, repo, ownerPassword)
	// Take the recovery key off the repository, as before this release.
	if err := os.WriteFile(filepath.Join(repo, "keys"), []byte(ownerPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	b := newRestoreBox(t, restic)
	if _, err := b.restore(t, recovery, "-repo", repo); err == nil {
		t.Fatal("restored without a key the recovery key opens")
	}
	pwFile := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(pwFile, []byte(ownerPassword+"\n"), 0o600)
	out, err := b.restore(t, recovery, "-repo", repo, "-repo-password-file", pwFile)
	if err != nil || strings.Contains(out, ownerPassword) {
		t.Fatalf("restore with the repository password: %v\n%s", err, out)
	}
}

// With the repository's own password, nothing but the check of the database
// tells a wrong recovery key: it must, whichever release the database is of,
// and leave nothing.
func TestRestoreChecksTheKeyWithTheRepositoryPassword(t *testing.T) {
	master := make([]byte, 32) // the fixtures': bytes 1 to 32
	for i := range master {
		master[i] = byte(i + 1)
	}
	encode := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString
	const refusal = "the recovery key does not decrypt the restored database"
	const password = "0wner-p4ss"
	prev := restoreSelf
	t.Cleanup(func() { restoreSelf = prev })
	for name, upgraded := range map[string]bool{"v0_15_3": false, "v0_18_0": false, "v0_18_0 upgraded": true} {
		t.Run(name, func(t *testing.T) {
			version, _, _ := strings.Cut(name, " ")
			db, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", version, "sheerglass.db"))
			if err != nil {
				t.Fatal(err)
			}
			if upgraded {
				p := filepath.Join(t.TempDir(), "state.db")
				if err := os.WriteFile(p, db, 0o600); err != nil {
					t.Fatal(err)
				}
				st, err := store.Open(p, store.Options{Master: master})
				if err != nil {
					t.Fatal(err)
				}
				out := filepath.Join(t.TempDir(), "backup.db")
				err = st.Backup(context.Background(), out)
				st.Close()
				if err != nil {
					t.Fatal(err)
				}
				if db, err = os.ReadFile(out); err != nil {
					t.Fatal(err)
				}
			}
			restoreSelf = func(_ context.Context, _ *backup.Restic, _ string, _ []byte, pw, _, _, dst string) (backup.Snapshot, error) {
				if pw != password {
					t.Error("the repository was not opened with its own password")
				}
				return backup.Snapshot{Short: "aaaa1111"}, os.WriteFile(dst, db, 0o600)
			}
			b := newRestoreBox(t, "restic")
			pwFile := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			wrong := encode(bytes.Repeat([]byte{9}, 32))
			_, err = b.restore(t, wrong, "-repo", "r", "-repo-password-file", pwFile)
			if err == nil || !strings.Contains(err.Error(), refusal) || strings.Contains(err.Error(), wrong) {
				t.Errorf("a wrong recovery key: %v", err)
			}
			if es, _ := os.ReadDir(b.state); len(es) != 0 {
				t.Errorf("files left: %v", es)
			}
			if _, err := b.restore(t, encode(master), "-repo", "r", "-repo-password-file", pwFile); err != nil {
				t.Fatalf("the right recovery key: %v", err)
			}
			if upgraded {
				return
			}
			// The restore encrypted a snapshot from before v0.20.0: it
			// scrubbed it too, as the first start may not.
			st, err := openBoxState(t, b.state)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if sc, err := st.ScrubState(context.Background()); err != nil || sc.Pending {
				t.Errorf("the restored database still holds plain text of before v0.20.0: %+v %v", sc, err)
			}
		})
	}
}

// A restore that was stopped leaves an empty database and its temporary
// file: the next one refuses, and names both.
func TestRestoreNamesWhatAStoppedOneLeft(t *testing.T) {
	b := newRestoreBox(t, "restic")
	if err := os.MkdirAll(b.state, 0o700); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(b.state, stateDB)
	for _, p := range []string{db, db + ".restore"} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := b.restore(t, "x", "-repo", "r")
	if err == nil || !strings.Contains(err.Error(), db+" already exists") || !strings.Contains(err.Error(), db+".restore") {
		t.Errorf("err = %v", err)
	}
	if es, _ := os.ReadDir(b.state); len(es) != 2 {
		t.Errorf("files after the refusal: %v", es)
	}
}

// A restore says where the audit log goes on: the heads it replaces (none on a
// lost box), the entries they named that the snapshot lacks, and the files it
// put aside, in its output and in audit.went-back.json. Nothing is signed until
// a person accepts the break; everything else works.
func TestRestoreReportsWhereItGoesOn(t *testing.T) {
	restic := writeFakeRestic(t)
	for _, lost := range []bool{true, false} {
		t.Run(map[bool]string{true: "a lost box", false: "the log's files still there"}[lost], func(t *testing.T) {
			repo := filepath.Join(t.TempDir(), "repo")
			recovery := lostBox(t, restic, repo, "0wner-p4ss")
			b := newRestoreBox(t, restic)
			if !lost {
				// The files of a log that went on after the snapshot.
				cfg, dir := initBox(t)
				withLog(t, cfg, func(l *audit.Log) {
					for range 4 {
						if _, err := l.Append(context.Background(), audit.Entry{OrgID: "default", Actor: "owner", Action: "a"}); err != nil {
							t.Fatal(err)
						}
					}
					if err := l.Keep(context.Background()); err != nil {
						t.Fatal(err)
					}
				})
				if err := os.MkdirAll(b.state, 0o700); err != nil {
					t.Fatal(err)
				}
				for _, n := range []string{audit.KeyFile, audit.HeadsFile} {
					raw, err := os.ReadFile(filepath.Join(dir, n))
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(b.state, n), raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			rootCopy := filepath.Join(t.TempDir(), "update", audit.WentBackFile)
			was := restoreWentBackCopy
			restoreWentBackCopy = rootCopy
			t.Cleanup(func() { restoreWentBackCopy = was })
			out, err := b.restore(t, recovery, "-repo", repo)
			if err != nil {
				t.Fatalf("restore: %v\n%s", err, out)
			}
			w, ok, err := audit.ReadWentBackOf(b.state, rootCopy)
			if err != nil || !ok || w.Cause != "restore" || w.Word != audit.Confirmed {
				t.Fatalf("%s: %+v, %v, %v", audit.WentBackFile, w, ok, err)
			}
			if lost {
				if !strings.Contains(out, "no heads of it were here") || len(w.PutAside) != 0 {
					t.Errorf("output:\n%s\nrecord %+v", out, w)
				}
			} else {
				if !strings.Contains(out, "replaces these heads") || !strings.Contains(out, "default up to entry") || len(w.PutAside) != 2 {
					t.Errorf("output:\n%s\nrecord %+v", out, w)
				}
				for _, n := range []string{audit.KeyFile, audit.HeadsFile} {
					if _, err := os.Lstat(filepath.Join(b.state, n)); err == nil {
						t.Errorf("%s is left in place", n)
					}
				}
				for _, p := range w.PutAside {
					if !strings.Contains(out, p) {
						t.Errorf("%s isn't named:\n%s", p, out)
					}
				}
			}
			if strings.Contains(out, recovery) {
				t.Fatal("the recovery key is in the output")
			}
			// Everything else works; nothing is signed until accepted.
			withLog(t, b.cfg, func(l *audit.Log) {
				ctx := context.Background()
				if _, err := l.Append(ctx, audit.Entry{OrgID: "default", Actor: "owner", Action: "after.restore"}); err != nil {
					t.Fatal(err)
				}
				r, err := l.CheckAll(ctx, 0)
				if err != nil {
					t.Fatal(err)
				}
				if r.State() == audit.Intact || !slices.ContainsFunc(r.Problems, func(p audit.Problem) bool { return p.Reason == audit.ReasonNoKey }) {
					t.Errorf("after the restore the log is %s: %+v", r.State(), r.Problems)
				}
			})
		})
	}
}

// The signing key is in no backup: not in the state backup (only a copy of the
// database goes to restic), not in an upgrade's (internal/upgrade), and the
// rehearsal's copy has none either (internal/upgrade).
func TestSigningKeyInNoBackup(t *testing.T) {
	restic := writeFakeRestic(t)
	repo := filepath.Join(t.TempDir(), "repo")
	_, state := lostBoxAt(t, restic, repo, "0wner-p4ss", func(*store.Store) {})
	key, err := os.ReadFile(filepath.Join(state, audit.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	snaps := 0
	for _, e := range ents {
		raw, err := os.ReadFile(filepath.Join(repo, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(e.Name(), "snap-") {
			snaps++
		}
		// The key file whole, and its sealed half (after the magic and the
		// public key, which the database has as the period's).
		if bytes.Contains(raw, key) || bytes.Contains(raw, key[37:]) || bytes.Contains(raw, []byte("SGAK\x01")) {
			t.Errorf("the state backup's %s has the signing key", e.Name())
		}
	}
	if snaps == 0 {
		t.Fatal("no snapshot was taken, so this proves nothing")
	}
}
