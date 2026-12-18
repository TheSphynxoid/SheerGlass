//go:build unix

package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"unsafe"

	"modernc.org/libc"
	sqlite3 "modernc.org/sqlite/lib"
)

// pinned is a database file held open from its check: its device and inode
// stay its own while it is.
type pinned struct {
	f        *os.File
	dev, ino uint64
}

// pinPlain opens path, never through a link and never waiting (a FIFO), and
// refuses it unless it is a regular file with one name.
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
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file with one name", path)
	}
	return &pinned{f: f, dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

func (p *pinned) Close() error { return p.f.Close() }

// plainInfo reports whether fi is a regular file with one name.
func plainInfo(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return fi.Mode().IsRegular() && ok && st.Nlink == 1
}

// openedBy refuses unless the file that db's one connection has open as its
// main database is p's. Until it is known, that connection makes no
// checkpoint when it closes: a file that is not p's is left unwritten.
func (p *pinned) openedBy(ctx context.Context, db *sql.DB) error {
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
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
		fd, err := mainFD(tls, h)
		if err != nil {
			return err
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return err
		}
		if uint64(st.Dev) != p.dev || uint64(st.Ino) != p.ino {
			return errors.New("the database file SQLite opened is not the one checked (it was replaced meanwhile)")
		}
		return dbConfig(tls, h, sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)
	})
}

// mainFD is the descriptor through which the connection h reads its main
// database: the unix VFS's file (SQLITE_FCNTL_FILE_POINTER), its field h, at
// the offset the driver's own type for it gives.
func mainFD(tls *libc.TLS, h uintptr) (int, error) {
	zMain, err := libc.CString("main")
	if err != nil {
		return 0, err
	}
	defer libc.Xfree(tls, zMain)
	out := libc.Xmalloc(tls, 16)
	if out == 0 {
		return 0, errors.New("store: no memory")
	}
	defer libc.Xfree(tls, out)
	clear(libc.GoBytes(out, 16))
	if rc := sqlite3.Xsqlite3_file_control(tls, h, zMain, sqlite3.SQLITE_FCNTL_FILE_POINTER, out); rc != sqlite3.SQLITE_OK {
		return 0, fmt.Errorf("store: the database's file can't be told: SQLite's answer is %d", rc)
	}
	var file uintptr
	switch unsafe.Sizeof(file) {
	case 8:
		file = uintptr(binary.NativeEndian.Uint64(libc.GoBytes(out, 8)))
	case 4:
		file = uintptr(binary.NativeEndian.Uint32(libc.GoBytes(out, 4)))
	}
	if file == 0 {
		return 0, errors.New("store: the database has no file open")
	}
	var u sqlite3.TunixFile
	fd := int32(binary.NativeEndian.Uint32(libc.GoBytes(file+unsafe.Offsetof(u.Fh), 4)))
	if fd < 0 {
		return 0, errors.New("store: the database has no file open")
	}
	return int(fd), nil
}
