//go:build !unix

package files

import (
	"errors"
	"io/fs"
)

// openFlags: there are no FIFOs to guard against on non-unix platforms.
const openFlags = 0

// swapped reports whether an open failed because the entry is gone since it was listed.
func swapped(err error) bool { return errors.Is(err, fs.ErrNotExist) }
