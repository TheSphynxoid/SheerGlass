package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// realSwap are the file operations of swapAside.
var realSwap = swapOps{
	link: os.Link,
	move: func(from, to string) error { // os.Rename would replace to
		a, err := windows.UTF16PtrFromString(from)
		if err != nil {
			return err
		}
		b, err := windows.UTF16PtrFromString(to)
		if err != nil {
			return err
		}
		if err := windows.MoveFileEx(a, b, windows.MOVEFILE_WRITE_THROUGH); err != nil {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
		}
		return nil
	},
	replace: os.Rename,
	remove:  os.Remove,
	busy: func(err error) bool {
		return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
			errors.Is(err, windows.ERROR_ACCESS_DENIED)
	},
	wait: func() {},
}

// replaceProgram puts next in the place of prog, which is running.
func (c *CLI) replaceProgram(next, prog string) error {
	return swapAside(c.swapOps(), next, prog, asidePath(prog))
}

// mayReplace is nil unless the person may not replace prog. It changes
// nothing: it opens the folder and the file with the rights a swap needs.
func mayReplace(prog string) error {
	const addFile, addFolder = 0x2, 0x4 // FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY
	for path, access := range map[string]uint32{filepath.Dir(prog): addFile | addFolder, prog: windows.DELETE} {
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return nil
		}
		h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err == nil {
			_ = windows.CloseHandle(h)
		} else if noRight(err) {
			return err
		}
	}
	return nil
}

// noRight reports whether err says that the person may not write there.
func noRight(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, windows.ERROR_WRITE_PROTECT)
}

// ownedByMe: the folder's own rights decide on Windows, as they do for the
// program itself.
func ownedByMe(fs.FileInfo) bool { return true }

// tryLock takes the lock on f, or reports that another process has it. It
// locks a byte far behind the text: a locked one could not be read.
func tryLock(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0,
		&windows.Overlapped{OffsetHigh: 1})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}
