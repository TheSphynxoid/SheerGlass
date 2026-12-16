package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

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
	oneStep: func(prog string) bool {
		const posixRename = 0x400 // FILE_SUPPORTS_POSIX_UNLINK_RENAME
		flags, err := diskFlags(filepath.Dir(prog))
		return err == nil && flags&posixRename != 0
	},
}

// openFor opens a file or folder for what access allows, and hinders nobody.
func openFor(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// canOpen is nil if path can be opened with access.
func canOpen(path string, access uint32) error {
	h, err := openFor(path, access)
	if err == nil {
		_ = windows.CloseHandle(h)
	}
	return err
}

// diskFlags says what the disk that path is on can do.
func diskFlags(path string) (flags uint32, err error) {
	h, err := openFor(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	err = windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, nil, 0)
	return flags, err
}

// replaceProgram puts next in the place of prog, which is running.
func (c *CLI) replaceProgram(next, prog string) error {
	fi, err := os.Stat(prog)
	if err != nil {
		return err
	}
	restore, err := allowMarks(prog)
	if err != nil {
		return err
	}
	// Windows replaces no file with the read-only mark. The new one has the
	// mark already, if the old one did.
	marked := fi.Mode().Perm()&0o200 == 0
	if marked {
		err = os.Chmod(prog, 0o600)
	}
	if err == nil {
		err = swapAside(c.swapOps(), next, prog, asidePath(prog))
	}
	if err != nil {
		if marked {
			_ = os.Chmod(prog, fi.Mode().Perm())
		}
		restore()
	}
	return err
}

// allowMarks gives this user the right to change the program's attributes,
// if the program's list of rights doesn't: Windows wants it for the second
// name and for the read-only mark. Whoever owns a file may change its list.
// The new program has the old list by then, so this ends with the old one;
// if that stays, restore puts its list back.
func allowMarks(prog string) (restore func(), err error) {
	err = canOpen(prog, windows.FILE_WRITE_ATTRIBUTES)
	if err == nil || !noRight(err) {
		return func() {}, nil // anything else shows in the swap
	}
	who, err := me()
	if err != nil {
		return nil, err
	}
	old, err := windows.GetNamedSecurityInfo(prog, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	head, entries, some := strings.Cut(old.String(), "(")
	list := head + "(A;;0x100;;;" + who.String() + ")" // FILE_WRITE_ATTRIBUTES
	if some {
		list += "(" + entries
	}
	sd, err := windows.SecurityDescriptorFromString(list)
	if err != nil {
		return nil, err
	}
	if err := setRights(prog, sd); err != nil {
		return nil, err
	}
	return func() { _ = setRights(prog, old) }, nil
}

// setRights gives path the list of rights in sd as it is. SetNamedSecurityInfo
// would add what the folder gives.
func setRights(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	h, err := openFor(path, windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION, sd)
}

// mayReplace is nil unless the person may not replace prog. It changes
// nothing: it opens the folder and the file with the rights a swap needs.
func mayReplace(prog string) error {
	const addFile, addFolder = 0x2, 0x4 // FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY
	for path, access := range map[string]uint32{filepath.Dir(prog): addFile | addFolder, prog: windows.DELETE} {
		if err := canOpen(path, access); err != nil && noRight(err) {
			return err
		}
	}
	// See allowMarks.
	if err := canOpen(prog, windows.FILE_WRITE_ATTRIBUTES); err != nil && noRight(err) {
		if err := canOpen(prog, windows.WRITE_DAC); err != nil && noRight(err) {
			return err
		}
	}
	return nil
}

// mayRemove is nil unless the person may not remove the file.
func mayRemove(path string) error {
	if err := canOpen(path, windows.DELETE); err != nil && noRight(err) {
		return err
	}
	return nil
}

// isRunning reports whether the program runs: Windows then lets nobody write
// to its file. Where the person may not write to it either, Windows doesn't
// say which it is. Then it counts as running if they may remove it: the
// start of this sheerglass has tried that already (tidySelf).
func isRunning(path string) bool {
	err := canOpen(path, windows.FILE_WRITE_DATA)
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || err != nil && noRight(err) && mayRemove(path) == nil
}

// ownGroup keeps the console's Ctrl-C from a program that is started: this
// one gets it, and ends the other.
func ownGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

// noRight reports whether err says that the person may not write there.
func noRight(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, windows.ERROR_WRITE_PROTECT)
}

// me is who the working folder belongs to: this user, or the administrators
// when this process has their rights.
func me() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	if token.IsElevated() {
		return windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	}
	u, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

// makePrivate makes a folder that only me, the administrators and the system
// may use, with all that is put in it. It has these rights from the start.
func makePrivate(dir string) error {
	who, err := me()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + who.String() + "D:P(A;OICI;FA;;;" + who.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	if err := windows.CreateDirectory(p, sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	return nil
}

// closeToOthers has nothing to do: a folder with other rights is not used.
func closeToOthers(string) error { return nil }

// stageIsMine reports whether the folder has the owner and the rights that
// makePrivate gives. On a disk that keeps no rights, everything is open to
// everybody, the program too.
func stageIsMine(dir string, _ fs.FileInfo) (bool, error) {
	if flags, err := diskFlags(dir); err != nil {
		// Only another user's private folder refuses even this.
		return false, ignoreNoRight(err)
	} else if flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return true, nil
	}
	who, err := me()
	if err != nil {
		return false, err
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, ignoreNoRight(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(who) {
		return false, err
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false, err
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil { // none: everybody may do everything
		return false, err
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return false, err
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			!sid.Equals(who) && !sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return false, nil
		}
	}
	return true, nil
}

func ignoreNoRight(err error) error {
	if noRight(err) {
		return nil
	}
	return err
}

// dressLike gives the new program the read-only mark of prog and its list of
// rights, as it is. The list comes last: it may not allow the mark. A file keeps its rights when it is renamed, so without
// this it would stay private.
func dressLike(next, prog string, mode fs.FileMode) error {
	if err := os.Chmod(next, mode); err != nil {
		return err
	}
	flags, err := diskFlags(next)
	if err != nil {
		return err
	}
	if flags&windows.FILE_PERSISTENT_ACLS != 0 {
		sd, err := windows.GetNamedSecurityInfo(prog, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		return setRights(next, sd)
	}
	return nil
}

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
