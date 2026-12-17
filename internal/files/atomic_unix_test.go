//go:build unix

package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO is refused without blocking.
func TestReadRegularFIFO(t *testing.T) {
	dir := t.TempDir()
	r := openRoot(t, dir)
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadRegular(r, "fifo", 100); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("fifo: %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

// A file that cannot be opened for lack of permission is an I/O error, not ErrChanged.
func TestReadRegularPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	dir := t.TempDir()
	r := openRoot(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	_, err := ReadRegular(r, "f", 10)
	if err == nil || errors.Is(err, ErrChanged) || errors.Is(err, ErrNotRegular) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("err = %v, want a permission error", err)
	}
}

// The file is replaced by a dangling symlink between Lstat and open: ELOOP or ENOENT is a swap.
func TestReadRegularSwappedDangling(t *testing.T) {
	dir := t.TempDir()
	r := openRoot(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "target"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterLstat = func(name string) {
		_ = os.Remove(filepath.Join(dir, name))
		_ = os.Symlink("nowhere", filepath.Join(dir, name))
	}
	t.Cleanup(func() { afterLstat = nil })
	if _, err := ReadRegular(r, "target", 10); !errors.Is(err, ErrChanged) {
		t.Fatalf("err = %v, want ErrChanged", err)
	}
}

// ReplaceAtomic sets the mode exactly, whatever the umask; WriteAtomic leaves it to the umask
// and never widens perm.
func TestReplaceAtomicMode(t *testing.T) {
	dir := t.TempDir()
	r := openRoot(t, dir)
	for _, m := range []os.FileMode{0o664, 0o600, 0o640} {
		if err := ReplaceAtomic(r, "f", []byte("x"), m); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(filepath.Join(dir, "f"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != m {
			t.Errorf("ReplaceAtomic %o: mode %o", m, fi.Mode().Perm())
		}
		if _, got, err := ReadRegularMode(r, "f", 10); err != nil || got != m {
			t.Errorf("ReadRegularMode = %o, %v; want %o", got, err, m)
		}
	}
	if err := WriteAtomic(r, "g", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "g")); err != nil || fi.Mode().Perm()&^0o644 != 0 {
		t.Errorf("WriteAtomic 0644: %v %v", fi, err)
	}
}
