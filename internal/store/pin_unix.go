//go:build unix

package store

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"

	"modernc.org/libc"
	sqlite3 "modernc.org/sqlite/lib"
)

// pinned is a file held open from its check: its device and inode stay its
// own while it is.
type pinned struct {
	f        *os.File
	dev, ino uint64
	size     int64
}

// pinPlain opens path, never through a link and never waiting (a FIFO), and
// refuses it unless it is a regular file with one name. A path that isn't
// there is os.ErrNotExist.
func pinPlain(path string) (*pinned, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, err
	}
	if !plainStat(&st) {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file with one name", path)
	}
	return &pinned{f: f, dev: uint64(st.Dev), ino: uint64(st.Ino), size: st.Size}, nil
}

func (p *pinned) Close() error { return p.f.Close() }

// is reports whether st is p's file.
func (p *pinned) is(st *syscall.Stat_t) bool {
	return uint64(st.Dev) == p.dev && uint64(st.Ino) == p.ino
}

func plainStat(st *syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Nlink == 1
}

// openedBy refuses unless the main database of c is p's file, under name
// (the name SQLite derives its WAL and shared memory from). It first has c
// make no checkpoint when it closes: a refused file is left unwritten
// (checkpointsOnClose turns it back on).
func (p *pinned) openedBy(c *sql.Conn, name string) error {
	return c.Raw(func(dc any) error {
		h, err := connHandle(dc)
		if err != nil {
			return err
		}
		tls := libc.NewTLS()
		defer tls.Close()
		if err := dbConfig(tls, h, sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true); err != nil {
			return err
		}
		fd, file, err := mainFile(tls, h)
		if err != nil {
			return err
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return err
		}
		if !p.is(&st) {
			return errors.New("the database file SQLite opened is not the one checked (it was replaced meanwhile)")
		}
		if file != name {
			return errors.New("SQLite opened the database under another name than the one checked (a link was put at its name)")
		}
		return nil
	})
}

// checkpointsOnClose sets whether c checkpoints when it closes.
func checkpointsOnClose(c *sql.Conn, on bool) error {
	return c.Raw(func(dc any) error {
		h, err := connHandle(dc)
		if err != nil {
			return err
		}
		tls := libc.NewTLS()
		defer tls.Close()
		return dbConfig(tls, h, sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, !on)
	})
}

// sidecarsOpened refuses unless every descriptor of this process open on
// name's WAL or shared memory (but the pins) is a regular file with one name:
// the WAL wal's file, and the shared memory shm's (or, with no shm, a file
// SQLite made). It reads them through /proc/self/fd, and refuses where that
// can't be read; the WAL must be found open.
func sidecarsOpened(name string, wal, shm *pinned) error {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("the files SQLite opened can't be told: %w", err)
	}
	skip := map[int]bool{int(wal.f.Fd()): true}
	if shm != nil {
		skip[int(shm.f.Fd())] = true
	}
	foundWAL := false
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || skip[fd] {
			continue
		}
		link := filepath.Join("/proc/self/fd", e.Name())
		target, err := os.Readlink(link)
		if err != nil {
			continue // closed meanwhile
		}
		var pin *pinned
		switch target {
		case name + "-wal":
			pin, foundWAL = wal, true
		case name + "-shm":
			pin = shm
		default:
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Stat(link, &st); err != nil {
			return err
		}
		if !plainStat(&st) {
			return fmt.Errorf("%s is not a regular file with one name", target)
		}
		if pin != nil && !pin.is(&st) {
			return fmt.Errorf("%s is not the file checked (it was replaced meanwhile)", target)
		}
	}
	if !foundWAL {
		return errors.New("SQLite did not open the WAL that was checked")
	}
	return nil
}

// mainFile is the descriptor and the name of the main database file of the
// connection h: the unix VFS's file (SQLITE_FCNTL_FILE_POINTER), its field h at
// the offset the driver's own type for it gives, and sqlite3_db_filename.
func mainFile(tls *libc.TLS, h uintptr) (int, string, error) {
	zMain, err := libc.CString("main")
	if err != nil {
		return 0, "", err
	}
	defer libc.Xfree(tls, zMain)
	out := libc.Xmalloc(tls, 16)
	if out == 0 {
		return 0, "", errors.New("store: no memory")
	}
	defer libc.Xfree(tls, out)
	clear(libc.GoBytes(out, 16))
	if rc := sqlite3.Xsqlite3_file_control(tls, h, zMain, sqlite3.SQLITE_FCNTL_FILE_POINTER, out); rc != sqlite3.SQLITE_OK {
		return 0, "", fmt.Errorf("store: the database's file can't be told: SQLite's answer is %d", rc)
	}
	var file uintptr
	switch unsafe.Sizeof(file) {
	case 8:
		file = uintptr(binary.NativeEndian.Uint64(libc.GoBytes(out, 8)))
	case 4:
		file = uintptr(binary.NativeEndian.Uint32(libc.GoBytes(out, 4)))
	}
	if file == 0 {
		return 0, "", errors.New("store: the database has no file open")
	}
	var u sqlite3.TunixFile
	fd := int32(binary.NativeEndian.Uint32(libc.GoBytes(file+unsafe.Offsetof(u.Fh), 4)))
	if fd < 0 {
		return 0, "", errors.New("store: the database has no file open")
	}
	zName := sqlite3.Xsqlite3_db_filename(tls, h, zMain)
	if zName == 0 {
		return 0, "", errors.New("store: the database has no name")
	}
	return int(fd), libc.GoString(zName), nil
}
