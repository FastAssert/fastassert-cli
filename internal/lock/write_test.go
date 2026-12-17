package lock

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

func wantPathCode(t *testing.T, err error, code int) {
	t.Helper()
	var pe *surface.PathError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("err = %v, want a PathError with code %d", err, code)
	}
}

func readOr(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func put(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWriteFiles(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFiles(dir, []byte("L1\n")); err != nil {
		t.Fatal(err)
	}
	if got := readOr(t, filepath.Join(dir, FileName)); got != "L1\n" {
		t.Errorf("lock = %q", got)
	}
	if got := readOr(t, filepath.Join(dir, ".gitattributes")); got != AttributesLine+"\n" {
		t.Errorf(".gitattributes = %q", got)
	}
	if got := readOr(t, filepath.Join(dir, ".gitignore")); got != IgnoreLine+"\n" {
		t.Errorf(".gitignore = %q", got)
	}
	// Again: no duplicate lines.
	if err := WriteFiles(dir, []byte("L2\n")); err != nil {
		t.Fatal(err)
	}
	if got := readOr(t, filepath.Join(dir, ".gitattributes")); got != AttributesLine+"\n" {
		t.Errorf(".gitattributes after a second write = %q", got)
	}
	if got := readOr(t, filepath.Join(dir, ".gitignore")); got != IgnoreLine+"\n" {
		t.Errorf(".gitignore after a second write = %q", got)
	}
	got, err := ReadFile(dir)
	if err != nil || string(got) != "L2\n" {
		t.Errorf("ReadFile = %q, %v", got, err)
	}
}

func TestWriteFilesExisting(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, ".gitignore", "node_modules/")                          // no trailing newline
	put(t, dir, ".gitattributes", "*.png binary\n"+AttributesLine+"\n") // already there
	if err := WriteFiles(dir, []byte("L\n")); err != nil {
		t.Fatal(err)
	}
	if got := readOr(t, filepath.Join(dir, ".gitignore")); got != "node_modules/\n"+IgnoreLine+"\n" {
		t.Errorf(".gitignore = %q", got)
	}
	if got := readOr(t, filepath.Join(dir, ".gitattributes")); got != "*.png binary\n"+AttributesLine+"\n" {
		t.Errorf(".gitattributes = %q", got)
	}
	// A line that only contains the text is not the exact line.
	put(t, dir, ".gitignore", "# "+IgnoreLine+"\n"+IgnoreLine+"x\n")
	if err := WriteFiles(dir, []byte("L\n")); err != nil {
		t.Fatal(err)
	}
	if got := readOr(t, filepath.Join(dir, ".gitignore")); got != "# "+IgnoreLine+"\n"+IgnoreLine+"x\n"+IgnoreLine+"\n" {
		t.Errorf(".gitignore = %q", got)
	}
	// CRLF line endings: the line is present.
	put(t, dir, ".gitignore", "a\r\n"+IgnoreLine+"\r\n")
	if err := WriteFiles(dir, []byte("L\n")); err != nil {
		t.Fatal(err)
	}
	if got := readOr(t, filepath.Join(dir, ".gitignore")); got != "a\r\n"+IgnoreLine+"\r\n" {
		t.Errorf("CRLF .gitignore = %q", got)
	}
}

// TestWriteFilesKeepsMode: a rewritten file keeps its mode; only a new file gets 0644
// (less the umask).
func TestWriteFilesKeepsMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	modes := map[string]os.FileMode{FileName: 0o600, attributesFile: 0o664, ignoreFile: 0o640}
	for name, m := range modes {
		put(t, dir, name, "x\n")
		if err := os.Chmod(filepath.Join(dir, name), m); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteFiles(dir, []byte("L\n")); err != nil {
		t.Fatal(err)
	}
	for name, m := range modes {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != m {
			t.Errorf("%s mode = %o, want %o", name, got, m)
		}
	}
	if got := readOr(t, filepath.Join(dir, attributesFile)); got != "x\n"+AttributesLine+"\n" {
		t.Errorf(".gitattributes = %q", got)
	}
	dir = t.TempDir()
	if err := WriteFiles(dir, []byte("L\n")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FileName, attributesFile, ignoreFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got&^0o644 != 0 {
			t.Errorf("new %s mode = %o, want at most 0644", name, got)
		}
	}
}

func TestReadFileAbsent(t *testing.T) {
	b, err := ReadFile(t.TempDir())
	if b != nil || err != nil {
		t.Fatalf("absent: %q, %v", b, err)
	}
	if _, err := ReadFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing workdir: no error")
	}
}

func TestReadFileRefuses(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, FileName), 0o750); err != nil {
		t.Fatal(err)
	}
	_, err := ReadFile(dir)
	wantPathCode(t, err, 4)

	dir = t.TempDir()
	f, err := os.Create(filepath.Join(dir, FileName)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxLockBytes + 1); err != nil { // sparse
		t.Fatal(err)
	}
	_ = f.Close()
	_, err = ReadFile(dir)
	wantPathCode(t, err, 4)
	if !strings.Contains(err.Error(), "fastassert.lock") {
		t.Errorf("error does not name the file: %v", err)
	}

	dir = t.TempDir()
	put(t, dir, "FastAssert.lock", "x")
	_, err = ReadFile(dir)
	wantPathCode(t, err, 2)
}

func TestWriteFilesRefuses(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		code  int
	}{
		{"oversize attributes", func(t *testing.T, dir string) {
			put(t, dir, ".gitattributes", strings.Repeat("x", maxTextBytes+1))
		}, 4},
		{"directory gitignore", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, ".gitignore"), 0o750); err != nil {
				t.Fatal(err)
			}
		}, 4},
		{"case-only lock", func(t *testing.T, dir string) { put(t, dir, "FASTASSERT.LOCK", "x") }, 2},
		{"case-only gitignore", func(t *testing.T, dir string) { put(t, dir, ".GitIgnore", "x") }, 2},
	}
	if runtime.GOOS != "windows" {
		tests = append(tests,
			struct {
				name  string
				setup func(t *testing.T, dir string)
				code  int
			}{"symlinked gitignore", func(t *testing.T, dir string) {
				put(t, dir, "elsewhere", "x\n")
				if err := os.Symlink("elsewhere", filepath.Join(dir, ".gitignore")); err != nil {
					t.Fatal(err)
				}
			}, 4},
			struct {
				name  string
				setup func(t *testing.T, dir string)
				code  int
			}{"symlinked lock", func(t *testing.T, dir string) {
				put(t, dir, "elsewhere", "x\n")
				if err := os.Symlink("elsewhere", filepath.Join(dir, FileName)); err != nil {
					t.Fatal(err)
				}
			}, 4})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			wantPathCode(t, WriteFiles(dir, []byte("L\n")), tt.code)
			// Nothing was written: the checks run before the first write.
			if tt.name != "symlinked lock" {
				if _, err := os.Lstat(filepath.Join(dir, FileName)); err == nil && tt.name != "case-only lock" {
					t.Error("fastassert.lock was written although the write was refused")
				}
			}
		})
	}
}

func TestWriteFilesSymlinkedLockNotFollowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	put(t, dir, "elsewhere", "keep")
	if err := os.Symlink("elsewhere", filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	_ = WriteFiles(dir, []byte("L\n"))
	if got := readOr(t, filepath.Join(dir, "elsewhere")); got != "keep" {
		t.Fatalf("symlink target written: %q", got)
	}
}

func TestWriteFilesIOError(t *testing.T) {
	if err := WriteFiles(filepath.Join(t.TempDir(), "missing"), []byte("L\n")); err == nil {
		t.Fatal("missing workdir: no error")
	}
	var pe *surface.PathError
	if err := WriteFiles(filepath.Join(t.TempDir(), "missing"), nil); errors.As(err, &pe) {
		t.Fatalf("a missing workdir is an I/O error, not a PathError: %v", err)
	}
}

func TestEnsureLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", "L\n"},
		{"a", "a\nL\n"},
		{"a\n", "a\nL\n"},
		{"L", "L"},
		{"a\nL", "a\nL"},
		{"L\r\n", "L\r\n"},
		{" L\n", " L\nL\n"},
		{"a\r\n", "a\r\nL\r\n"},
		{"a\r\nb", "a\r\nb\r\nL\r\n"},
		{"a\nb\r\n", "a\nb\r\nL\n"}, // the first line ending decides
	}
	for _, tt := range tests {
		got, changed := ensureLine([]byte(tt.in), "L")
		if string(got) != tt.want || changed != (tt.in != tt.want) {
			t.Errorf("ensureLine(%q) = %q, %v; want %q", tt.in, got, changed, tt.want)
		}
	}
}

// failOn makes writeAtomic fail for name, so a test can check what a partial write leaves.
func failOn(t *testing.T, name string) {
	t.Helper()
	orig := writeAtomic
	writeAtomic = func(r *os.Root, n string, data []byte, perm os.FileMode, keep bool) error {
		if n == name {
			return errors.New("injected write failure")
		}
		return orig(r, n, data, perm, keep)
	}
	t.Cleanup(func() { writeAtomic = orig })
}

// The text files are written before the lockfile: a failure on the lockfile leaves the
// attribute lines in place and the old lockfile unchanged, and a failure on .gitattributes
// leaves the lockfile untouched.
func TestWriteFilesOrder(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, FileName, "OLD\n")
	failOn(t, FileName)
	if err := WriteFiles(dir, []byte("NEW\n")); err == nil {
		t.Fatal("injected failure not returned")
	}
	if got := readOr(t, filepath.Join(dir, FileName)); got != "OLD\n" {
		t.Errorf("lock = %q", got)
	}
	if got := readOr(t, filepath.Join(dir, ".gitattributes")); got != AttributesLine+"\n" {
		t.Errorf(".gitattributes = %q", got)
	}
	if got := readOr(t, filepath.Join(dir, ".gitignore")); got != IgnoreLine+"\n" {
		t.Errorf(".gitignore = %q", got)
	}

	dir = t.TempDir()
	put(t, dir, FileName, "OLD\n")
	failOn(t, attributesFile)
	if err := WriteFiles(dir, []byte("NEW\n")); err == nil {
		t.Fatal("injected failure not returned")
	}
	if got := readOr(t, filepath.Join(dir, FileName)); got != "OLD\n" {
		t.Errorf("lock = %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".gitignore")); err == nil {
		t.Error(".gitignore written after .gitattributes failed")
	}
}

// Before writing, the lockfile is only Lstat-ed, never read: a lockfile over the read cap is
// replaced, not refused (ReadFile refused it earlier in lock --update).
func TestWriteFilesDoesNotReadLock(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, FileName)) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxLockBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := WriteFiles(dir, []byte("L\n")); err != nil {
		t.Fatal(err)
	}
	if got := readOr(t, filepath.Join(dir, FileName)); got != "L\n" {
		t.Errorf("lock = %q", got)
	}
}
