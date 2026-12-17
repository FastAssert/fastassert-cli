package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/files"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Load reads and parses workdir/fastassert.yaml, with now as the clock (C9, C10). It returns
// nil, nil when the file is absent. Errors:
//   - a *surface.PathError with code 2 for a fastassert.yml or a name that differs from
//     fastassert.yaml only in letter case, with or without the real file beside it;
//   - a *surface.PathError with code 4 for a symlink, a non-regular file, a file that changed
//     while it was read, or one over MaxBytes;
//   - a *Error for content the file holds (exit 2);
//   - any other read error, wrapped and not a PathError (exit 3 in the command).
func Load(workdir string, now time.Time) (*Config, error) {
	r, err := os.OpenRoot(workdir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	names, err := listNames(r)
	if err != nil {
		return nil, err
	}
	if err := wrongName(names); err != nil {
		return nil, err
	}
	data, err := files.ReadRegular(r, FileName, MaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case errors.Is(err, files.ErrNotRegular), errors.Is(err, files.ErrChanged), errors.Is(err, files.ErrTooLarge):
		return nil, &surface.PathError{Path: FileName, Reason: err.Error(), Code: 4}
	case err != nil:
		return nil, fmt.Errorf("read %q: %w", FileName, err)
	}
	c, err := Parse(data, now)
	if err != nil {
		return nil, mapTooLarge(err)
	}
	return c, nil
}

// listNames returns the names in r's top directory.
func listNames(r *os.Root) ([]string, error) {
	d, err := r.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	return names, err
}

// wrongName refuses fastassert.yml and any case variant of fastassert.yaml (code 2).
func wrongName(names []string) error {
	const yml = "fastassert.yml"
	for _, n := range names {
		if n == yml || (n != FileName && strings.EqualFold(n, yml)) {
			return &surface.PathError{Path: n, Reason: fmt.Sprintf("is not read; rename %q to %s", n, FileName), Code: 2}
		}
	}
	if n, ok := files.CaseClash(names, FileName); ok {
		return &surface.PathError{Path: n, Reason: fmt.Sprintf("differs from %q only in letter case; rename %q to %s", FileName, n, FileName), Code: 2}
	}
	return nil
}

// mapTooLarge turns Parse's ErrTooLarge into a code-4 *surface.PathError; others pass through.
func mapTooLarge(err error) error {
	if errors.Is(err, ErrTooLarge) {
		return &surface.PathError{Path: FileName, Reason: err.Error(), Code: 4}
	}
	return err
}
