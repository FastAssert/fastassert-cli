package lock

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/FastAssert/fastassert-cli/internal/files"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The lockfile's name in the working directory, and the lines lock --update keeps in
// .gitattributes and .gitignore (L11).
const (
	FileName       = "fastassert.lock"
	AttributesLine = "fastassert.lock text eol=lf"
	IgnoreLine     = ".fastassert/"

	attributesFile = ".gitattributes"
	ignoreFile     = ".gitignore"
	maxTextBytes   = 1 << 20
)

// writeAtomic writes one file: files.ReplaceAtomic with keep (an existing file, whose mode is
// kept exactly), else files.WriteAtomic. A test swaps it to inject a failure on one file.
var writeAtomic = func(r *os.Root, name string, data []byte, perm os.FileMode, keep bool) error {
	if keep {
		return files.ReplaceAtomic(r, name, data, perm)
	}
	return files.WriteAtomic(r, name, data, perm)
}

// newFileMode is the mode of a file lock --update creates (less the umask).
const newFileMode = 0o644

// caseCheck refuses name when names holds an entry equal to it in another letter case (code 2).
func caseCheck(names []string, name string) error {
	if n, ok := files.CaseClash(names, name); ok {
		return &surface.PathError{Path: n, Reason: fmt.Sprintf("differs from %q only in letter case; rename or delete it", name), Code: 2}
	}
	return nil
}

// readIn reads name in r through files.ReadRegularMode (L11) and returns its bytes and mode:
// nil, 0, nil when it does not exist. A symlink, non-regular file, a file changed while opened,
// or one over limit is a *surface.PathError with code 4; a name that exists only in another
// letter case, code 2.
func readIn(r *os.Root, names []string, name string, limit int64) ([]byte, os.FileMode, error) {
	if err := caseCheck(names, name); err != nil {
		return nil, 0, err
	}
	data, perm, err := files.ReadRegularMode(r, name, limit)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, 0, nil
	case errors.Is(err, files.ErrNotRegular), errors.Is(err, files.ErrChanged), errors.Is(err, files.ErrTooLarge):
		return nil, 0, &surface.PathError{Path: name, Reason: err.Error(), Code: 4}
	case err != nil:
		return nil, 0, fmt.Errorf("read %q: %w", name, err)
	}
	if data == nil {
		data = []byte{}
	}
	return data, perm, nil
}

// openWorkdir opens workdir as a root and lists its names, for the letter-case check.
func openWorkdir(workdir string) (*os.Root, []string, error) {
	r, err := os.OpenRoot(workdir)
	if err != nil {
		return nil, nil, err
	}
	d, err := r.Open(".")
	if err != nil {
		_ = r.Close()
		return nil, nil, err
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		_ = r.Close()
		return nil, nil, err
	}
	return r, names, nil
}

// ReadFile returns the bytes of workdir/fastassert.lock, or nil, nil when there is none. It
// refuses (a *surface.PathError) a symlink, a non-regular file or one over MaxLockBytes (code
// 4), and a name that differs from fastassert.lock only in letter case (code 2). It does not
// parse the file; that is Read's job.
func ReadFile(workdir string) ([]byte, error) {
	r, names, err := openWorkdir(workdir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	data, _, err := readIn(r, names, FileName, MaxLockBytes)
	return data, err
}

// ensureLine returns data with line added as its own line when no line of data equals it
// exactly (a trailing \r is ignored, for CRLF files), with a line ending first when data is
// non-empty and does not end in one. The line ending is that of data's first line: \r\n when
// it has one, else \n. changed reports whether anything was added.
func ensureLine(data []byte, line string) ([]byte, bool) {
	for _, l := range bytes.Split(data, []byte("\n")) {
		if string(bytes.TrimSuffix(l, []byte("\r"))) == line {
			return data, false
		}
	}
	eol := "\n"
	if i := bytes.IndexByte(data, '\n'); i > 0 && data[i-1] == '\r' {
		eol = "\r\n"
	}
	out := append([]byte{}, data...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, eol...)
	}
	return append(append(out, line...), eol...), true
}

// WriteFiles writes data as workdir/fastassert.lock and makes sure .gitattributes holds
// AttributesLine and .gitignore holds IgnoreLine (L11). All three are checked before anything
// is written. The two text files are read (absent, or a regular file of at most 1 MiB); the
// lockfile, which lock --update has already read, is only Lstat-ed: absent or a regular file.
// A symlink, a non-regular file or an over-cap text file is a *surface.PathError with code 4,
// and a name that exists only in another letter case, code 2. Each file is written whole
// through files.ReplaceAtomic with the mode it has, or files.WriteAtomic with 0644 when it is
// new: the text files first, and only when a line was added, then the lockfile last, so a
// failure never leaves a new lockfile without its eol=lf line. Other errors are I/O errors.
func WriteFiles(workdir string, data []byte) error {
	r, names, err := openWorkdir(workdir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if err := caseCheck(names, FileName); err != nil {
		return err
	}
	type write struct {
		name string
		data []byte
		perm os.FileMode
		keep bool
	}
	lockWrite := write{FileName, data, newFileMode, false}
	if fi, err := r.Lstat(FileName); err == nil {
		if !fi.Mode().IsRegular() {
			return &surface.PathError{Path: FileName, Reason: files.ErrNotRegular.Error(), Code: 4}
		}
		lockWrite.perm, lockWrite.keep = fi.Mode().Perm(), true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect %q: %w", FileName, err)
	}
	var writes []write
	for _, t := range [...]struct{ name, line string }{{attributesFile, AttributesLine}, {ignoreFile, IgnoreLine}} {
		old, perm, err := readIn(r, names, t.name, maxTextBytes)
		if err != nil {
			return err
		}
		if out, changed := ensureLine(old, t.line); changed {
			if old == nil {
				writes = append(writes, write{t.name, out, newFileMode, false})
			} else {
				writes = append(writes, write{t.name, out, perm, true})
			}
		}
	}
	writes = append(writes, lockWrite)
	for _, w := range writes {
		if err := writeAtomic(r, w.name, w.data, w.perm, w.keep); err != nil {
			return fmt.Errorf("write %q: %w", w.name, err)
		}
	}
	return nil
}
