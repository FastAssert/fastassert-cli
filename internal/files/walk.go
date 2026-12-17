// Package files is the only package that reads the repo tree. It never follows a symlink,
// never opens anything but a regular file, and checks that each file and directory it opens is
// the one it listed, so a tree changed during the walk cannot redirect it. Every skip is
// reported with a reason; hitting the entry cap is an error, never a partial result.
// Spec: "Go binary: package layout"; SECURITY.md.
package files

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
)

// Limits bound a walk. Skip lists directory base names that are never entered, at any depth;
// ".git" is always skipped, whatever Skip says.
type Limits struct {
	MaxFileSize int64
	MaxEntries  int
	MaxDepth    int
	Skip        []string
}

// DefaultLimits: 1 MB per file, 20,000 entries, depth 64, and the usual dependency and build
// directories skipped (most repos would cross the entry cap on node_modules alone).
func DefaultLimits() Limits {
	return Limits{
		MaxFileSize: 1 << 20,
		MaxEntries:  20000,
		MaxDepth:    64,
		Skip:        []string{".git", ".fastassert", ".worktrees", "node_modules", ".venv", "venv", "dist", "build"},
	}
}

// File is one regular file that was read: its slash-separated path relative to the root, and
// its contents.
type File struct {
	Path string
	Data []byte
}

// Reason says why an entry was not read.
type Reason string

// Skip reasons.
const (
	ReasonExcluded   Reason = "excluded"    // directory on the skip list
	ReasonSymlink    Reason = "symlink"     // a symbolic link, never followed
	ReasonNotRegular Reason = "not-regular" // FIFO, socket, device
	ReasonTooLarge   Reason = "too-large"   // over MaxFileSize, at listing or while reading
	ReasonBinary     Reason = "binary"      // a NUL byte in the first 8,000 bytes
	ReasonChanged    Reason = "changed"     // not the file or directory that was listed
	ReasonUnreadable Reason = "unreadable"  // permission or I/O error
	ReasonTooDeep    Reason = "too-deep"    // directory deeper than MaxDepth
)

// Skipped is an entry that was not read, and why. Path is the raw name from the tree and may
// hold control characters or escape sequences: renderers must quote it.
type Skipped struct {
	Path   string
	Reason Reason
}

// LimitError is returned when a walk crosses a cap that must fail the run rather than skip.
type LimitError struct {
	Limit string // "entries"
	Max   int
	Dir   string // the directory whose listing crossed the cap
	Flag  string // the command-line flag that raises it
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("more than %d %s in the walk (crossed while listing %q; raise it with %s)", e.Max, e.Limit, e.Dir, e.Flag)
}

const (
	binarySniff = 8000
	batchSize   = 256
)

// Walk reads every regular file under root in lexical order, calling fn for each, and returns
// the entries it skipped. An error from fn, or a *LimitError, stops the walk and is returned;
// the skipped list is then incomplete and must be discarded, never reported as a result.
func Walk(root string, lim Limits, fn func(File) error) ([]Skipped, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return WalkRoot(r, lim, fn)
}

// WalkRoot is Walk over a directory the caller already holds open as r, so a caller that has
// checked the directory itself walks exactly that directory, not whatever its path names now.
// Paths are relative to r. r is not closed.
func WalkRoot(r *os.Root, lim Limits, fn func(File) error) ([]Skipped, error) {
	listed, err := r.Stat(".")
	if err != nil {
		return nil, err
	}
	w := walker{lim: lim, fn: fn, skip: map[string]bool{".git": true}}
	for _, name := range lim.Skip {
		w.skip[name] = true
	}
	err = w.dir(r, ".", listed, 0)
	return w.skipped, err
}

type walker struct {
	lim     Limits
	fn      func(File) error
	skip    map[string]bool
	entries int
	skipped []Skipped
}

func (w *walker) report(path string, why Reason) {
	w.skipped = append(w.skipped, Skipped{Path: path, Reason: why})
}

func join(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

type entry struct {
	name string
	info fs.FileInfo
}

// dir walks the directory open as d (an os.Root tied to its handle, so later changes to the
// path above it cannot redirect the walk). listed is what the parent's listing saw.
func (w *walker) dir(d *os.Root, rel string, listed fs.FileInfo, depth int) error {
	f, err := d.Open(".")
	if err != nil {
		w.report(rel, ReasonUnreadable)
		return nil
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		w.report(rel, ReasonUnreadable)
		return nil
	}
	if !opened.IsDir() || !os.SameFile(listed, opened) {
		w.report(rel, ReasonChanged)
		return nil
	}
	entries, err := w.list(d, f, rel)
	if err != nil {
		var le *LimitError
		if errors.As(err, &le) {
			return err
		}
		w.report(rel, ReasonUnreadable)
		return nil
	}
	for _, e := range entries {
		p := join(rel, e.name)
		mode := e.info.Mode()
		switch {
		case mode&fs.ModeSymlink != 0:
			w.report(p, ReasonSymlink)
		case e.info.IsDir():
			switch {
			case w.skip[e.name]:
				w.report(p, ReasonExcluded)
			case depth+1 > w.lim.MaxDepth:
				w.report(p, ReasonTooDeep)
			default:
				if err := w.subdir(d, e, p, depth+1); err != nil {
					return err
				}
			}
		case !mode.IsRegular():
			w.report(p, ReasonNotRegular)
		case e.info.Size() > w.lim.MaxFileSize:
			w.report(p, ReasonTooLarge)
		default:
			if err := w.file(d, e, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// list reads the directory in batches, counting every entry against MaxEntries as it goes so a
// huge directory trips the cap before it is held in memory, then Lstats and sorts the entries.
func (w *walker) list(d *os.Root, f *os.File, rel string) ([]entry, error) {
	var names []string
	for {
		batch, err := f.ReadDir(batchSize)
		w.entries += len(batch)
		if w.entries > w.lim.MaxEntries {
			return nil, &LimitError{Limit: "entries", Max: w.lim.MaxEntries, Dir: rel, Flag: "--max-entries"}
		}
		for _, de := range batch {
			names = append(names, de.Name())
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(names)
	entries := make([]entry, 0, len(names))
	for _, name := range names {
		info, err := d.Lstat(name)
		if err != nil {
			w.report(join(rel, name), ReasonUnreadable)
			continue
		}
		entries = append(entries, entry{name: name, info: info})
	}
	return entries, nil
}

// openFailed classifies an open error by looking again: a name that is now a symlink (for
// example one escaping the root, which os.Root refuses) is a symlink; one that is now a different
// entry (a directory replaced by a file) is changed; anything else is unreadable.
func (w *walker) openFailed(d *os.Root, e entry, p string) {
	info, err := d.Lstat(e.name)
	switch {
	case err != nil:
		w.report(p, ReasonUnreadable)
	case info.Mode()&fs.ModeSymlink != 0:
		w.report(p, ReasonSymlink)
	case !os.SameFile(e.info, info) || info.Mode().Type() != e.info.Mode().Type():
		// The type check matters too: Linux can give a replacement the inode number of the
		// entry just deleted, so SameFile alone may call a new file the listed directory.
		w.report(p, ReasonChanged)
	default:
		w.report(p, ReasonUnreadable)
	}
}

func (w *walker) subdir(d *os.Root, e entry, p string, depth int) error {
	sub, err := d.OpenRoot(e.name)
	if err != nil {
		w.openFailed(d, e, p)
		return nil
	}
	defer func() { _ = sub.Close() }()
	return w.dir(sub, p, e.info, depth)
}

func (w *walker) file(d *os.Root, e entry, p string) error {
	f, err := d.OpenFile(e.name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		w.openFailed(d, e, p)
		return nil
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		w.report(p, ReasonUnreadable)
		return nil
	}
	if !opened.Mode().IsRegular() || !os.SameFile(e.info, opened) {
		w.report(p, ReasonChanged)
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, w.lim.MaxFileSize+1))
	if err != nil {
		w.report(p, ReasonUnreadable)
		return nil
	}
	if int64(len(data)) > w.lim.MaxFileSize {
		w.report(p, ReasonTooLarge)
		return nil
	}
	if bytes.IndexByte(data[:min(len(data), binarySniff)], 0) >= 0 {
		w.report(p, ReasonBinary)
		return nil
	}
	return w.fn(File{Path: p, Data: data})
}
