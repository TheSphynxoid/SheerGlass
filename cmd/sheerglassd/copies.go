package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Copies of the state database that can be left in its folder, each made by
// something that removes it when it ends, and didn't because it was killed:
//
//   - the folder of the server's own state backup;
//   - what a rollback writes beside the database before it takes its place
//     (upgrade.IsRestoreCopy);
//   - what sheerglassd restore writes.
//
// A person can have made something of the same name. So only what is certainly
// SheerGlass's goes, by its name, its kind and what is in it; anything else
// with such a name is told of and stays.

// inUseFor is how long after its last write a rollback's copy may still be in
// use: a rollback is root's and takes no lock. It renames the copy soon after
// it wrote it.
const inUseFor = time.Minute

// copyLooked is called between the look at a copy and its removal; for tests.
var copyLooked = func(path string) {}

// oldCopies is what removeCopies did.
type oldCopies struct {
	gone []string // the names removed
	// doubt is what was left alone (upgrade.LeftAlone), a sentence for each.
	doubt []string
}

// removeCopies removes those copies from stateDir. Its error names what
// couldn't be removed. The caller has the folder to itself (lockState) and a
// database in it, so no state backup is running, and a restore that is still
// writing looks for its file before it uses it. No link is followed, in the
// folder either.
func removeCopies(stateDir string, now time.Time) (did oldCopies, err error) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return did, err
	}
	defer root.Close()
	names, err := namesIn(root, ".")
	if err != nil {
		return did, err
	}
	slices.Sort(names)
	var left []error
	for _, name := range names {
		n, isBackup := strings.CutPrefix(name, backup.SelfCopyPrefix)
		isBackup = isBackup && n != "" && strings.Trim(n, "0123456789") == ""
		isRollback, _ := upgrade.IsRestoreCopy(name, stateDB, now)
		isRestore := name == backup.RestoreTemp(stateDB)
		if !isBackup && !isRollback && !isRestore {
			continue
		}
		path := filepath.Join(stateDir, name)
		fi, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		why := ""
		var files []string
		if err == nil {
			switch {
			case isBackup:
				files, why, err = notABackups(root, name, n, fi)
			case !fi.Mode().IsRegular():
				why = notAFile(fi)
			case isRollback:
				if _, ours := upgrade.IsRestoreCopy(name, stateDB, fi.ModTime()); !ours {
					why = upgrade.WhyNotOurs
				} else if now.Sub(fi.ModTime()) < inUseFor {
					err = errors.New("a rollback may be using it")
				}
			case isRestore:
				why, err = notARestores(root, name, fi)
			}
		}
		if why != "" && err == nil {
			did.doubt = append(did.doubt, upgrade.LeftAlone(path, why))
			continue
		}
		if err == nil {
			copyLooked(path)
			// The folder itself goes only if it is empty by then, so a file that
			// came meanwhile stays.
			for _, f := range files {
				if rerr := root.Remove(filepath.Join(name, f)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					err = errors.Join(err, rerr)
				}
			}
			if err == nil {
				err = root.Remove(name)
			}
		}
		if err != nil && isBackup {
			if _, why, werr := notABackups(root, name, n, fi); werr == nil && why != "" {
				did.doubt = append(did.doubt, upgrade.LeftAlone(path, why))
				continue
			}
		}
		if err != nil {
			left = append(left, fmt.Errorf("%s: %w", path, err))
			continue
		}
		did.gone = append(did.gone, name)
	}
	return did, errors.Join(left...)
}

func namesIn(root *os.Root, dir string) ([]string, error) {
	d, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}

func notAFile(fi fs.FileInfo) string {
	if fi.Mode()&os.ModeSymlink != 0 {
		return "it is a link, and SheerGlass makes none there"
	}
	return "it is no file, and SheerGlass makes only a file of that name"
}

// notABackups is why the folder name, which ends in number, may not be one of
// the server's own state backup; "" if it certainly is, with the files in it.
func notABackups(root *os.Root, name, number string, fi fs.FileInfo) (files []string, why string, err error) {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return nil, "it is a link, and SheerGlass makes none there", nil
	case !fi.IsDir():
		return nil, "it is no folder, and SheerGlass makes only a folder of that name", nil
	case !upgrade.RandomName(number, fi.ModTime()):
		return nil, upgrade.WhyNotOurs, nil
	}
	files, err = namesIn(root, name)
	if err != nil {
		return nil, "", err
	}
	for _, f := range files {
		fi, err := root.Lstat(filepath.Join(name, f))
		if err != nil {
			return nil, "", err
		}
		if !slices.Contains(backup.SelfCopyFiles, f) || !fi.Mode().IsRegular() {
			return nil, "there is something in it that SheerGlass didn't put there", nil
		}
	}
	return files, "", nil
}

// notARestores is why the file name may not be what a killed restore left; ""
// if it certainly is. A restore gives its file another name as soon as it is
// whole, so what it leaves is cut short. One that is whole is somebody's copy.
func notARestores(root *os.Root, name string, fi fs.FileInfo) (string, error) {
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	const magic = "SQLite format 3\x00"
	head := make([]byte, 32)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	head = head[:n]
	if m := min(n, len(magic)); !bytes.Equal(head[:m], []byte(magic[:m])) {
		return upgrade.WhyNotOurs, nil
	}
	if n < cap(head) {
		return "", nil
	}
	page := int64(binary.BigEndian.Uint16(head[16:]))
	if page == 1 {
		page = 65536
	}
	if fi.Size() >= page*int64(binary.BigEndian.Uint32(head[28:])) {
		return "it is a whole database, and a restore that was stopped leaves a part of one", nil
	}
	return "", nil
}
