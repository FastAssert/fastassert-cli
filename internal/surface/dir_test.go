package surface

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func sampleFile(role, view string) *File {
	return &File{
		Method: MethodTest, Role: role, View: view, RunID: "run-1", Producer: testProducer,
		Tools:   []any{map[string]any{"name": "t_" + role, "inputSchema": map[string]any{"type": "object"}}},
		Prompts: []any{}, Resources: []any{}, Evidence: []Evidence{},
	}
}

func encoded(t testing.TB, f *File) []byte {
	t.Helper()
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWrite(t testing.TB, dir string, f *File) string {
	t.Helper()
	p, err := WriteFile(dir, f)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return p
}

func skipWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
}

func TestWriteReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	a, b := sampleFile("viewer", "default"), sampleFile("viewer", "repos")
	if p := mustWrite(t, dir, a); p != ".fastassert/surface/viewer.json" {
		t.Fatalf("path = %q", p)
	}
	if p := mustWrite(t, dir, b); p != ".fastassert/surface/viewer@repos.json" {
		t.Fatalf("path = %q", p)
	}
	got, err := ReadDir(dir)
	if err != nil || len(got) != 2 {
		t.Fatalf("ReadDir = %v, %v", got, err)
	}
	for i, want := range []*File{a, b} {
		if !bytes.Equal(encoded(t, got[i]), encoded(t, want)) {
			t.Fatalf("file %d differs", i)
		}
	}
	// Rewriting replaces; no temp files are left.
	mustWrite(t, dir, a)
	ents, _ := os.ReadDir(filepath.Join(dir, SurfaceDir))
	if len(ents) != 2 {
		t.Fatalf("entries left: %v", ents)
	}
	fi, err := os.Stat(filepath.Join(dir, SurfaceDir, "viewer.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The exact mode depends on the umask; what matters is a regular file nobody else can write.
	if !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0) {
		t.Fatalf("mode = %v", fi.Mode())
	}
}

func TestWriteFileInvalidWritesNothing(t *testing.T) {
	dir := t.TempDir()
	f := sampleFile("viewer", "default")
	f.Role = "../x"
	if _, err := WriteFile(dir, f); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".fastassert")); err == nil {
		t.Fatal("directory created for an invalid file")
	}
	if _, err := WriteFile(dir, nil); err == nil {
		t.Fatal("nil file accepted")
	}
	if _, err := WriteFile(filepath.Join(dir, "missing"), sampleFile("viewer", "default")); err == nil {
		t.Fatal("missing workdir accepted")
	}
}

func TestWriteFileConcurrent(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = WriteFile(dir, sampleFile(fmt.Sprintf("role%d", i), "default"))
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", i, err)
		}
	}
	got, err := ReadDir(dir)
	if err != nil || len(got) != 8 {
		t.Fatalf("ReadDir = %d files, %v", len(got), err)
	}
}

func wantPathError(t *testing.T, err error, code int) {
	t.Helper()
	var pe *PathError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("want PathError{%d}, got %#v", code, err)
	}
	if !strings.Contains(pe.Error(), fmt.Sprintf("%q", pe.Path)) {
		t.Fatalf("error does not quote its path: %v", pe)
	}
}

func TestWriteFileRefuses(t *testing.T) {
	skipWindows(t)
	t.Run("symlinked .fastassert", func(t *testing.T) {
		dir, target := t.TempDir(), t.TempDir()
		if err := os.Symlink(target, filepath.Join(dir, ".fastassert")); err != nil {
			t.Fatal(err)
		}
		_, err := WriteFile(dir, sampleFile("viewer", "default"))
		wantPathError(t, err, 4)
		if ents, _ := os.ReadDir(target); len(ents) != 0 {
			t.Fatalf("wrote through the link: %v", ents)
		}
	})
	t.Run("symlinked surface", func(t *testing.T) {
		dir, target := t.TempDir(), t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, SurfaceDir)); err != nil {
			t.Fatal(err)
		}
		_, err := WriteFile(dir, sampleFile("viewer", "default"))
		wantPathError(t, err, 4)
		if ents, _ := os.ReadDir(target); len(ents) != 0 {
			t.Fatalf("wrote through the link: %v", ents)
		}
	})
	t.Run("surface is a file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, SurfaceDir), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := WriteFile(dir, sampleFile("viewer", "default"))
		wantPathError(t, err, 4)
	})
	t.Run(".fastassert is a file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".fastassert"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := WriteFile(dir, sampleFile("viewer", "default"))
		wantPathError(t, err, 4)
	})
}

func TestWriteFileCaseCollision(t *testing.T) {
	dir := t.TempDir()
	sdir := filepath.Join(dir, SurfaceDir)
	if err := os.MkdirAll(sdir, 0o750); err != nil {
		t.Fatal(err)
	}
	// On a case-insensitive filesystem this name already is the target's; on a case-sensitive
	// one it is a different file. Either way the write is refused.
	if err := os.WriteFile(filepath.Join(sdir, "Admin.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := WriteFile(dir, sampleFile("admin", "default"))
	wantPathError(t, err, 2)
	if !strings.Contains(err.Error(), "Admin.json") {
		t.Fatalf("error does not name the existing file: %v", err)
	}
}

func TestWriteFileTempCleanup(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	mustWrite(t, dir, sampleFile("viewer", "default"))
	// Make the target a directory so the rename fails after the temp file is written.
	if err := os.Remove(filepath.Join(dir, SurfaceDir, "viewer.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, SurfaceDir, "viewer.json"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFile(dir, sampleFile("viewer", "default")); err == nil {
		t.Fatal("rename over a directory succeeded")
	}
	ents, _ := os.ReadDir(filepath.Join(dir, SurfaceDir))
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestReadDirMissing(t *testing.T) {
	got, err := ReadDir(t.TempDir())
	if got != nil || err != nil {
		t.Fatalf("ReadDir = %v, %v", got, err)
	}
	// A .fastassert without surface/ is also fine.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadDir(dir); got != nil || err != nil {
		t.Fatalf("ReadDir = %v, %v", got, err)
	}
}

func TestReadDirRefuses(t *testing.T) {
	good := encoded(t, sampleFile("viewer", "default"))
	admin := sampleFile("admin", "default")
	cases := []struct {
		name  string
		setup func(t *testing.T, sdir string)
		file  string // quoted in the error
		hint  string
	}{
		{"symlink", func(t *testing.T, sdir string) {
			skipWindows(t)
			if err := os.Symlink(filepath.Join(sdir, "real"), filepath.Join(sdir, "viewer.json")); err != nil {
				t.Fatal(err)
			}
		}, "viewer.json", "symlink"},
		{"subdirectory", func(t *testing.T, sdir string) {
			if err := os.Mkdir(filepath.Join(sdir, "sub"), 0o750); err != nil {
				t.Fatal(err)
			}
		}, "sub", ""},
		{"non-json", func(t *testing.T, sdir string) {
			write(t, sdir, "notes.txt", []byte("hi"))
		}, "notes.txt", ".json"},
		{"temp leftover", func(t *testing.T, sdir string) {
			write(t, sdir, ".viewer.json.tmp-0123456789abcdef", good)
		}, ".viewer.json.tmp-0123456789abcdef", "delete it and rerun the tests"},
		{"non-canonical", func(t *testing.T, sdir string) {
			write(t, sdir, "viewer.json", append([]byte(" "), good...))
		}, "viewer.json", ""},
		{"wrong name", func(t *testing.T, sdir string) {
			write(t, sdir, "viewer.json", encoded(t, admin))
		}, "viewer.json", "admin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			sdir := filepath.Join(dir, SurfaceDir)
			if err := os.MkdirAll(sdir, 0o750); err != nil {
				t.Fatal(err)
			}
			c.setup(t, sdir)
			got, err := ReadDir(dir)
			if err == nil || got != nil {
				t.Fatalf("ReadDir = %v, %v", got, err)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%q", c.file)) || !strings.Contains(err.Error(), c.hint) {
				t.Fatalf("error %q lacks %q / %q", err, fmt.Sprintf("%q", c.file), c.hint)
			}
		})
	}
	t.Run("byte total", func(t *testing.T) {
		dir := t.TempDir()
		sdir := filepath.Join(dir, SurfaceDir)
		if err := os.MkdirAll(sdir, 0o750); err != nil {
			t.Fatal(err)
		}
		write(t, sdir, "a.json", bytes.Repeat([]byte("x"), 20<<20))
		write(t, sdir, "b.json", bytes.Repeat([]byte("x"), MaxRunBytes+1-(20<<20)))
		_, err := ReadDir(dir)
		if err == nil || !strings.Contains(err.Error(), `"b.json"`) || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("one file over the cap", func(t *testing.T) {
		dir := t.TempDir()
		sdir := filepath.Join(dir, SurfaceDir)
		if err := os.MkdirAll(sdir, 0o750); err != nil {
			t.Fatal(err)
		}
		write(t, sdir, "a.json", bytes.Repeat([]byte("x"), MaxRunBytes+1))
		if _, err := ReadDir(dir); err == nil || !strings.Contains(err.Error(), `"a.json"`) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("symlinked parent", func(t *testing.T) {
		skipWindows(t)
		dir, target := t.TempDir(), t.TempDir()
		if err := os.MkdirAll(filepath.Join(target, "surface"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, ".fastassert")); err != nil {
			t.Fatal(err)
		}
		_, err := ReadDir(dir)
		wantPathError(t, err, 4)
	})
	t.Run("surface is a file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, ".fastassert"), "surface", []byte("x"))
		_, err := ReadDir(dir)
		wantPathError(t, err, 4)
	})
	t.Run("missing workdir", func(t *testing.T) {
		if _, err := ReadDir(filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Fatal("missing workdir accepted")
		}
	})
}

func write(t testing.TB, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadRunMarker(t *testing.T) {
	setup := func(t *testing.T, content string) string {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, ".fastassert"), "run.json", []byte(content))
		return dir
	}
	if id, err := ReadRunMarker(setup(t, `{"runId":"run-1"}`+"\n")); id != "run-1" || err != nil {
		t.Fatalf("valid: %q %v", id, err)
	}
	if id, err := ReadRunMarker(t.TempDir()); id != "" || err != nil {
		t.Fatalf("missing: %q %v", id, err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
		t.Fatal(err)
	}
	if id, err := ReadRunMarker(dir); id != "" || err != nil {
		t.Fatalf("missing file: %q %v", id, err)
	}
	bad := map[string]string{
		"path chars": `{"runId":"a/b"}`,
		"extra key":  `{"runId":"a","x":1}`,
		"no key":     `{}`,
		"not string": `{"runId":1}`,
		"not object": `[]`,
		"garbage":    `nope`,
		"duplicate":  `{"runId":"a","runId":"b"}`,
		"2 KiB":      `{"runId":"a"}` + strings.Repeat(" ", 2048),
	}
	for name, content := range bad {
		t.Run(name, func(t *testing.T) {
			if id, err := ReadRunMarker(setup(t, content)); err == nil || id != "" {
				t.Fatalf("accepted: %q %v", id, err)
			}
		})
	}
	t.Run("exactly 1 KiB", func(t *testing.T) {
		body := `{"runId":"a"}`
		if id, err := ReadRunMarker(setup(t, body+strings.Repeat(" ", 1024-len(body)))); id != "a" || err != nil {
			t.Fatalf("%q %v", id, err)
		}
	})
	t.Run("symlinked file", func(t *testing.T) {
		skipWindows(t)
		dir := setup(t, `{"runId":"a"}`)
		real := filepath.Join(dir, "real.json")
		write(t, dir, "real.json", []byte(`{"runId":"a"}`))
		_ = os.Remove(filepath.Join(dir, ".fastassert", "run.json"))
		if err := os.Symlink(real, filepath.Join(dir, ".fastassert", "run.json")); err != nil {
			t.Fatal(err)
		}
		if id, err := ReadRunMarker(dir); err == nil || id != "" {
			t.Fatalf("followed a symlink: %q %v", id, err)
		}
	})
	t.Run("symlinked directory", func(t *testing.T) {
		skipWindows(t)
		dir, target := t.TempDir(), setup(t, `{"runId":"a"}`)
		if err := os.Symlink(filepath.Join(target, ".fastassert"), filepath.Join(dir, ".fastassert")); err != nil {
			t.Fatal(err)
		}
		_, err := ReadRunMarker(dir)
		wantPathError(t, err, 4)
	})
	t.Run("directory marker", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ".fastassert", "run.json"), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRunMarker(dir); err == nil {
			t.Fatal("directory accepted")
		}
	})
	t.Run("missing workdir", func(t *testing.T) {
		if _, err := ReadRunMarker(filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Fatal("missing workdir accepted")
		}
	})
}

// swapOnCheck sets afterCheck so that, right after the directory rel (slash-separated, under
// dir) passes its check, it is moved away and replaced by a symlink to link (relative, so it
// stays inside the root and os.Root would follow it).
func swapOnCheck(t *testing.T, dir, rel, link string) {
	t.Helper()
	afterCheck = func(p string) {
		if p != rel {
			return
		}
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.Rename(full, full+".moved"); err != nil {
			t.Errorf("swap: %v", err)
			return
		}
		if err := os.Symlink(link, full); err != nil {
			t.Errorf("swap: %v", err)
		}
	}
	t.Cleanup(func() { afterCheck = nil })
}

func TestWriteFileSwappedAfterCheck(t *testing.T) {
	skipWindows(t)
	for _, c := range []struct{ rel, link string }{
		{".fastassert", "other"},
		{SurfaceDir, "../other"},
	} {
		t.Run(c.rel, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, SurfaceDir), 0o750); err != nil {
				t.Fatal(err)
			}
			other := filepath.Join(dir, "other")
			if err := os.MkdirAll(filepath.Join(other, "surface"), 0o750); err != nil {
				t.Fatal(err)
			}
			swapOnCheck(t, dir, c.rel, c.link)
			_, err := WriteFile(dir, sampleFile("viewer", "default"))
			wantPathError(t, err, 4)
			for _, d := range []string{other, filepath.Join(other, "surface")} {
				ents, _ := os.ReadDir(d)
				for _, e := range ents {
					if e.Name() != "surface" {
						t.Fatalf("wrote %q into the symlink target", filepath.Join(d, e.Name()))
					}
				}
			}
		})
	}
}

func TestReadDirSwappedAfterCheck(t *testing.T) {
	skipWindows(t)
	for _, c := range []struct{ rel, link string }{
		{".fastassert", "other"},
		{SurfaceDir, "../other/surface"},
	} {
		t.Run(c.rel, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, SurfaceDir), 0o750); err != nil {
				t.Fatal(err)
			}
			// The symlink target holds a valid surface file the real directory does not.
			planted := filepath.Join(dir, "other", "surface")
			if err := os.MkdirAll(planted, 0o750); err != nil {
				t.Fatal(err)
			}
			write(t, planted, "viewer.json", encoded(t, sampleFile("viewer", "default")))
			swapOnCheck(t, dir, c.rel, c.link)
			got, err := ReadDir(dir)
			if got != nil {
				t.Fatalf("read %d files through the symlink", len(got))
			}
			wantPathError(t, err, 4)
		})
	}
}

func TestReadRunMarkerSwappedAfterCheck(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "other"), 0o750); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "other"), "run.json", []byte(`{"runId":"planted"}`))
	swapOnCheck(t, dir, ".fastassert", "other")
	id, err := ReadRunMarker(dir)
	if id != "" {
		t.Fatalf("read run ID %q through the symlink", id)
	}
	wantPathError(t, err, 4)
}

func TestReadDirTooManyEntries(t *testing.T) {
	dir := t.TempDir()
	sdir := filepath.Join(dir, SurfaceDir)
	if err := os.MkdirAll(sdir, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxDirEntries; i++ {
		write(t, sdir, fmt.Sprintf("r%d.json", i), nil)
	}
	_, err := ReadDir(dir)
	if err == nil || !strings.Contains(err.Error(), "delete stale files") || strings.Contains(err.Error(), "--") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadRunMarkerMessages(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
		t.Fatal(err)
	}
	for content, want := range map[string]string{
		`{"runId":1}`:     "runId is not a string",
		`{"runId":"a/b"}`: `runId "a/b" is not a valid run ID`,
		`[]`:              `must be exactly {"runId": "..."}`,
		`nope`:            "run.json",
	} {
		write(t, filepath.Join(dir, ".fastassert"), "run.json", []byte(content))
		_, err := ReadRunMarker(dir)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want ErrInvalid containing %q", content, err, want)
		}
	}
}

// TestReadDirTooManyValues (cli#46 Part B): the entries of all a run's surface files hold at
// most MaxRunValues values together, the lockfile cap, since one lockfile holds them all: two
// files each under the per-file cap, together over it, are refused, which bounds what audit and
// lock --update hold. At the cap they are read.
func TestReadDirTooManyValues(t *testing.T) {
	if MaxRunValues != 1<<20 {
		t.Fatalf("MaxRunValues = %d, want 1<<20", MaxRunValues)
	}
	withX := func(role string, n int) *File {
		f := sampleFile(role, "default")
		f.Tools = []any{map[string]any{"name": "t", "inputSchema": map[string]any{"x": make([]any, n)}}}
		return f
	}
	// One file's entry as written: the entry, its name, role, view, inputSchema and x: 6 values,
	// then the elements.
	dir := t.TempDir()
	mustWrite(t, dir, withX("admin", MaxRunValues/2-6))
	mustWrite(t, dir, withX("viewer", MaxRunValues/2-6))
	if _, err := ReadDir(dir); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	mustWrite(t, dir, withX("viewer", MaxRunValues/2-5))
	_, err := ReadDir(dir)
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "values in total") {
		t.Fatalf("one over the cap: got %v, want ErrTooLarge naming the total", err)
	}
}
