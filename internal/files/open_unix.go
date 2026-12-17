//go:build unix

package files

import (
	"errors"
	"io/fs"
	"syscall"
)

// openFlags keeps an open from blocking if a listed file was replaced by a FIFO.
const openFlags = syscall.O_NONBLOCK

// swapped reports whether an open failed the way it does when the entry was replaced after it
// was listed: by a symlink loop or a symlink to nothing (ELOOP), a path that is no longer a
// directory (ENOTDIR), or one that is gone (ENOENT).
func swapped(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, fs.ErrNotExist)
}
