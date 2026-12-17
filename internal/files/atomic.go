package files

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Errors from ReadRegular; test with errors.Is.
var (
	ErrNotRegular = errors.New("is a symbolic link or not a regular file; refusing to read it")
	ErrChanged    = errors.New("changed while it was being read; refusing to use it")
	ErrTooLarge   = errors.New("is over the size limit")
)

// afterLstat, when set by a test, runs between ReadRegular's Lstat and its open, so a test can
// swap the file in that window. Nil in production.
var afterLstat func(name string)

// WriteAtomic writes data to name inside r: a temp file .<name>.tmp-<16 hex> is created with
// O_EXCL and perm (filtered by the umask, as for any new file), written, synced, closed and
// renamed over name. The temp file is removed on every error. Rename replaces the directory
// entry, so an existing symlink or hard link at name is replaced, never written through. Never
// O_APPEND.
func WriteAtomic(r *os.Root, name string, data []byte, perm os.FileMode) error {
	return writeAtomic(r, name, data, perm, false)
}

// ReplaceAtomic is WriteAtomic for a file whose mode is kept: the temp file is set to perm
// exactly (on the open file, not filtered by the umask) before the rename.
func ReplaceAtomic(r *os.Root, name string, data []byte, perm os.FileMode) error {
	return writeAtomic(r, name, data, perm, true)
}

func writeAtomic(r *os.Root, name string, data []byte, perm os.FileMode, exact bool) error {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := "." + name + tempMark + hex.EncodeToString(suffix[:])
	out, err := r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if exact {
		err = out.Chmod(perm)
	}
	if err == nil {
		_, err = out.Write(data)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, name)
	}
	if err != nil {
		_ = r.Remove(tmp)
		return err
	}
	return nil
}

const tempMark = ".tmp-"

// IsTemp reports whether name looks like a WriteAtomic temp file: a dot name holding ".tmp-".
func IsTemp(name string) bool {
	return strings.HasPrefix(name, ".") && strings.Contains(name, tempMark)
}

// CaseClash returns the first of names that differs from name only in letter case
// (strings.EqualFold, not equal), and whether there is one.
func CaseClash(names []string, name string) (string, bool) {
	for _, n := range names {
		if n != name && strings.EqualFold(n, name) {
			return n, true
		}
	}
	return "", false
}

// ReadRegular reads name inside r, at most limit bytes. name must be a regular file when
// Lstat-ed (a symlink, FIFO, device or directory is ErrNotRegular, and a FIFO is never opened
// in a way that blocks), and the opened file must be the one Lstat saw (ErrChanged). Over
// limit is ErrTooLarge. A missing file returns an error matching fs.ErrNotExist. An open that
// fails as a swap would (a symlink loop, not a directory, gone) is ErrChanged; other errors
// (permission, I/O) come from the filesystem unchanged.
func ReadRegular(r *os.Root, name string, limit int64) ([]byte, error) {
	data, _, err := ReadRegularMode(r, name, limit)
	return data, err
}

// ReadRegularMode is ReadRegular that also returns the permission bits of the file it read.
func ReadRegularMode(r *os.Root, name string, limit int64) ([]byte, os.FileMode, error) {
	fi, err := r.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, ErrNotRegular
	}
	if fi.Size() > limit {
		return nil, 0, fmt.Errorf("%w of %d bytes", ErrTooLarge, limit)
	}
	if afterLstat != nil {
		afterLstat(name)
	}
	f, err := r.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		if swapped(err) {
			return nil, 0, ErrChanged
		}
		return nil, 0, err // permission or I/O: not a refusal, the caller reports it as I/O
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(fi, opened) {
		return nil, 0, ErrChanged
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(data)) > limit {
		return nil, 0, fmt.Errorf("%w of %d bytes", ErrTooLarge, limit)
	}
	return data, opened.Mode().Perm(), nil
}
