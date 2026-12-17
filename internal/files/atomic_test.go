package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func noTemps(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	r := openRoot(t, dir)
	if err := WriteAtomic(r, "a.txt", []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(r, "a.txt", []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "a.txt")) //nolint:gosec // test temp dir
	if err != nil || string(got) != "two" {
		t.Fatalf("got %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(dir, "a.txt"))
		if fi.Mode().Perm()&^0o022 != 0o644&^0o022 {
			t.Errorf("mode %v", fi.Mode())
		}
	}
	noTemps(t, dir)
}

// A hard link to the target is not written through: rename replaces the name, not the inode.
func TestWriteAtomicHardLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hard links")
	}
	dir, other := t.TempDir(), t.TempDir()
	victim := filepath.Join(other, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, "a.txt")); err != nil {
		t.Skip(err)
	}
	if err := WriteAtomic(openRoot(t, dir), "a.txt", []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "keep" { //nolint:gosec // test temp dir
		t.Fatalf("victim changed to %q", got)
	}
}

func TestWriteAtomicCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("rename over a directory")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "a.txt"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(openRoot(t, dir), "a.txt", []byte("x"), 0o644); err == nil {
		t.Fatal("rename over a non-empty directory succeeded")
	}
	noTemps(t, dir)
	// A name that cannot be created at all fails before any temp file exists.
	if err := WriteAtomic(openRoot(t, dir), "missing/a.txt", []byte("x"), 0o644); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
}

func TestReadRegular(t *testing.T) {
	dir := t.TempDir()
	r := openRoot(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegular(r, "ok", 5)
	if err != nil || string(got) != "12345" {
		t.Fatalf("ok: %q, %v", got, err)
	}
	if _, err := ReadRegular(r, "ok", 4); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over cap: %v, want ErrTooLarge", err)
	}
	if _, err := ReadRegular(r, "missing", 4); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v, want ErrNotExist", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(r, "d", 4); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: %v, want ErrNotRegular", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Symlink("ok", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegular(r, "link", 100); !errors.Is(err, ErrNotRegular) {
		t.Errorf("symlink: %v, want ErrNotRegular", err)
	}
}

// The file is swapped for a symlink to another regular file between Lstat and open.
func TestReadRegularSwapped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	r := openRoot(t, dir)
	for _, n := range []string{"target", "other"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	afterLstat = func(name string) {
		_ = os.Remove(filepath.Join(dir, name))
		_ = os.Symlink("other", filepath.Join(dir, name))
	}
	t.Cleanup(func() { afterLstat = nil })
	if _, err := ReadRegular(r, "target", 100); !errors.Is(err, ErrChanged) {
		t.Fatalf("swap: %v, want ErrChanged", err)
	}
}

func TestIsTempAndCaseClash(t *testing.T) {
	for name, want := range map[string]bool{
		".fastassert.lock.tmp-0123456789abcdef": true, "..gitignore.tmp-ab": true,
		"fastassert.lock.tmp-ab": false, ".gitignore": false, "x.json": false,
	} {
		if got := IsTemp(name); got != want {
			t.Errorf("IsTemp(%q) = %v", name, got)
		}
	}
	names := []string{"a", "fastassert.lock", "FastAssert.LOCK", "b"}
	if got, ok := CaseClash(names, "fastassert.lock"); !ok || got != "FastAssert.LOCK" {
		t.Errorf("CaseClash = %q, %v", got, ok)
	}
	if got, ok := CaseClash([]string{"fastassert.lock", "x"}, "fastassert.lock"); ok || got != "" {
		t.Errorf("CaseClash exact = %q, %v", got, ok)
	}
}
