package files

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// tree writes files (slash paths) under a new temp dir and returns it.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// symlink makes a link or skips the test where the platform refuses (Windows without
// developer mode).
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

type result struct {
	read    map[string]string
	order   []string
	skipped []Skipped
	err     error
}

func walk(t *testing.T, root string, lim Limits, hook func(File)) result {
	t.Helper()
	r := result{read: map[string]string{}}
	r.skipped, r.err = Walk(root, lim, func(f File) error {
		r.read[f.Path] = string(f.Data)
		r.order = append(r.order, f.Path)
		if hook != nil {
			hook(f)
		}
		return nil
	})
	return r
}

func reasonOf(skipped []Skipped, path string) Reason {
	for _, s := range skipped {
		if s.Path == path {
			return s.Reason
		}
	}
	return ""
}

func TestWalkRefusesSymlinks(t *testing.T) {
	outside := tree(t, map[string]string{"secret.txt": "SECRET"})
	root := tree(t, map[string]string{"ok.txt": "ok"})
	symlink(t, filepath.Join(outside, "secret.txt"), filepath.Join(root, "link_file"))
	symlink(t, outside, filepath.Join(root, "link_dir"))
	symlink(t, "ok.txt", filepath.Join(root, "link_inside"))

	r := walk(t, root, DefaultLimits(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, p := range []string{"link_file", "link_dir", "link_inside"} {
		if got := reasonOf(r.skipped, p); got != ReasonSymlink {
			t.Errorf("%s: reason %q, want %q", p, got, ReasonSymlink)
		}
	}
	for p, body := range r.read {
		if strings.Contains(body, "SECRET") {
			t.Fatalf("read outside content through %s", p)
		}
	}
	if !reflect.DeepEqual(r.order, []string{"ok.txt"}) {
		t.Fatalf("read %v, want only ok.txt", r.order)
	}
}

// TestWalkSwappedToSymlink: a file listed as regular and swapped for a link before it is opened
// is never read. An in-root link is caught by the identity check ("changed"); a link that
// escapes the root is refused by os.Root and reported as a symlink. The walk continues.
func TestWalkSwappedToSymlink(t *testing.T) {
	outside := tree(t, map[string]string{"secret.txt": "SECRET"})
	for _, tc := range []struct {
		name, target string
		want         Reason
	}{
		{"in root", "c.txt", ReasonChanged},
		{"escaping", filepath.Join(outside, "secret.txt"), ReasonSymlink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tree(t, map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c", "d.txt": "d"})
			swapped := false
			r := walk(t, root, DefaultLimits(), func(f File) {
				if f.Path == "a.txt" && !swapped {
					swapped = true
					b := filepath.Join(root, "b.txt")
					if err := os.Remove(b); err != nil {
						t.Fatal(err)
					}
					symlink(t, tc.target, b)
				}
			})
			if r.err != nil {
				t.Fatal(r.err)
			}
			if got := reasonOf(r.skipped, "b.txt"); got != tc.want {
				t.Fatalf("b.txt: reason %q, want %q (skipped %v)", got, tc.want, r.skipped)
			}
			if _, read := r.read["b.txt"]; read {
				t.Fatal("swapped file was read")
			}
			if r.read["d.txt"] != "d" {
				t.Fatal("walk did not continue after the swap")
			}
		})
	}
}

// TestWalkSwappedDir: a directory listed as a directory and swapped for a link to another
// in-root directory is reported as changed and not descended.
func TestWalkSwappedDir(t *testing.T) {
	root := tree(t, map[string]string{"a/f.txt": "f", "d/x.txt": "x", "e/y.txt": "y"})
	swapped := false
	r := walk(t, root, DefaultLimits(), func(f File) {
		if f.Path == "a/f.txt" && !swapped {
			swapped = true
			d := filepath.Join(root, "d")
			if err := os.RemoveAll(d); err != nil {
				t.Fatal(err)
			}
			symlink(t, "e", d)
		}
	})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "d"); got != ReasonChanged {
		t.Fatalf("d: reason %q, want %q (skipped %v)", got, ReasonChanged, r.skipped)
	}
	for p := range r.read {
		if strings.HasPrefix(p, "d/") {
			t.Fatalf("descended into the swapped directory: read %s", p)
		}
	}
	if r.read["e/y.txt"] != "y" {
		t.Fatal("e/y.txt not read")
	}
}

// TestWalkDirSwappedForFile: a directory listed as a directory and replaced by a regular file
// is reported as changed (not unreadable) and nothing under it is read.
func TestWalkDirSwappedForFile(t *testing.T) {
	root := tree(t, map[string]string{"a/f.txt": "f", "d/x.txt": "x"})
	swapped := false
	r := walk(t, root, DefaultLimits(), func(f File) {
		if f.Path == "a/f.txt" && !swapped {
			swapped = true
			d := filepath.Join(root, "d")
			if err := os.RemoveAll(d); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d, []byte("now a file"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "d"); got != ReasonChanged {
		t.Fatalf("d: reason %q, want %q (skipped %v)", got, ReasonChanged, r.skipped)
	}
}

// TestWalkReadsUnchangedFile fails loudly if the identity check misfires (for example on a
// platform where os.SameFile needs data the listing does not have) and every file is skipped.
func TestWalkReadsUnchangedFile(t *testing.T) {
	root := tree(t, map[string]string{"a.txt": "1", "sub/b.txt": "2", "sub/deeper/c.txt": "3"})
	r := walk(t, root, DefaultLimits(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if len(r.skipped) != 0 || len(r.read) != 3 {
		t.Fatalf("read %v, skipped %v; want 3 files and no skips", r.order, r.skipped)
	}
}

func TestWalkEntryCapSingleDir(t *testing.T) {
	root := tree(t, map[string]string{})
	for i := 0; i < 30; i++ {
		if err := os.WriteFile(filepath.Join(root, "file"+string(rune('a'+i%26))+strings.Repeat("_", i/26)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lim := DefaultLimits()
	lim.MaxEntries = 20
	r := walk(t, root, lim, nil)
	var le *LimitError
	if !errors.As(r.err, &le) {
		t.Fatalf("err %v, want *LimitError", r.err)
	}
	if le.Limit != "entries" || le.Max != 20 || le.Dir != "." {
		t.Fatalf("LimitError %+v", le)
	}
	if msg := le.Error(); !strings.Contains(msg, "--max-entries") || !strings.Contains(msg, "20") || !strings.Contains(msg, "in the walk") {
		t.Fatalf("message %q must name the whole-walk cap, the directory and the flag", msg)
	}
	if len(r.read) != 0 {
		t.Fatalf("read %d files from a directory over the cap", len(r.read))
	}
}

func TestWalkEntryCapEscapesDir(t *testing.T) {
	dir := "\x1b[31mx"
	files := map[string]string{}
	for i := 0; i < 30; i++ {
		files[dir+"/f"+string(rune('a'+i%26))+strings.Repeat("_", i/26)] = "x"
	}
	root := tree(t, files)
	lim := DefaultLimits()
	lim.MaxEntries = 20
	r := walk(t, root, lim, nil)
	var le *LimitError
	if !errors.As(r.err, &le) || le.Dir != dir {
		t.Fatalf("err %v, want *LimitError for %q", r.err, dir)
	}
	if msg := le.Error(); strings.Contains(msg, "\x1b") || !strings.Contains(msg, `\x1b`) {
		t.Fatalf("directory name not escaped in %q", msg)
	}
}

func TestWalkSizeCap(t *testing.T) {
	root := tree(t, map[string]string{
		"exact.bin": strings.Repeat("a", 1<<20),
		"over.bin":  strings.Repeat("a", 1<<20+1),
	})
	r := walk(t, root, DefaultLimits(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "over.bin"); got != ReasonTooLarge {
		t.Fatalf("over.bin: %q, want %q", got, ReasonTooLarge)
	}
	if len(r.read["exact.bin"]) != 1<<20 {
		t.Fatal("a file of exactly the cap must be read")
	}
}

// TestWalkSizeCapGrowing: a file that grows past the cap after it was listed is not read in full.
func TestWalkSizeCapGrowing(t *testing.T) {
	root := tree(t, map[string]string{"a.txt": "a", "b.txt": "small"})
	lim := DefaultLimits()
	lim.MaxFileSize = 10
	grown := false
	r := walk(t, root, lim, func(f File) {
		if f.Path == "a.txt" && !grown {
			grown = true
			r, err := os.OpenRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			fh, err := r.OpenFile("b.txt", os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fh.WriteString(strings.Repeat("x", 100))
			_ = fh.Close()
		}
	})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "b.txt"); got != ReasonTooLarge {
		t.Fatalf("b.txt: %q, want %q", got, ReasonTooLarge)
	}
}

func TestWalkBinary(t *testing.T) {
	at := func(i int) string {
		b := bytes.Repeat([]byte("a"), 9000)
		b[i] = 0
		return string(b)
	}
	root := tree(t, map[string]string{"nul_7999.txt": at(7999), "nul_8000.txt": at(8000)})
	r := walk(t, root, DefaultLimits(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "nul_7999.txt"); got != ReasonBinary {
		t.Fatalf("NUL at 7999: %q, want %q", got, ReasonBinary)
	}
	if _, ok := r.read["nul_8000.txt"]; !ok {
		t.Fatal("NUL at 8000 is past the sniff window and must be read")
	}
}

func TestWalkSkipList(t *testing.T) {
	files := map[string]string{"src/ok.go": "ok", "a/build/out.txt": "x", ".git/HEAD": "ref"}
	for i := 0; i < 30; i++ {
		files["node_modules/m"+string(rune('a'+i%26))+strings.Repeat("_", i/26)] = "x"
	}
	root := tree(t, files)
	lim := DefaultLimits()
	lim.MaxEntries = 20 // node_modules alone would cross it if it were listed
	r := walk(t, root, lim, nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, p := range []string{"node_modules", "a/build", ".git"} {
		if got := reasonOf(r.skipped, p); got != ReasonExcluded {
			t.Errorf("%s: %q, want %q", p, got, ReasonExcluded)
		}
	}
	if !reflect.DeepEqual(r.order, []string{"src/ok.go"}) {
		t.Fatalf("read %v, want only src/ok.go", r.order)
	}

	lim = DefaultLimits()
	lim.Skip = nil
	r = walk(t, root, lim, nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, ".git"); got != ReasonExcluded {
		t.Fatalf(".git must stay excluded with an empty skip list, got %q", got)
	}
	if _, ok := r.read["node_modules/ma"]; !ok {
		t.Fatal("with Skip: nil, node_modules is walked")
	}
}

func TestWalkDepth(t *testing.T) {
	root := tree(t, map[string]string{"a/b/ok.txt": "ok", "a/b/c/deep.txt": "deep"})
	lim := DefaultLimits()
	lim.MaxDepth = 2
	r := walk(t, root, lim, nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "a/b/c"); got != ReasonTooDeep {
		t.Fatalf("a/b/c: %q, want %q (skipped %v)", got, ReasonTooDeep, r.skipped)
	}
	if r.read["a/b/ok.txt"] != "ok" {
		t.Fatal("a/b/ok.txt not read")
	}
}

func TestWalkDeterministic(t *testing.T) {
	root := tree(t, map[string]string{"b/2.txt": "", "a/1.txt": "", "c.txt": "", "a/0.txt": ""})
	first := walk(t, root, DefaultLimits(), nil)
	second := walk(t, root, DefaultLimits(), nil)
	want := []string{"a/0.txt", "a/1.txt", "b/2.txt", "c.txt"}
	if !reflect.DeepEqual(first.order, want) || !reflect.DeepEqual(second.order, want) {
		t.Fatalf("order %v / %v, want %v", first.order, second.order, want)
	}
}

func TestWalkCallbackErrorStops(t *testing.T) {
	root := tree(t, map[string]string{"a.txt": "", "b.txt": ""})
	stop := errors.New("stop")
	calls := 0
	_, err := Walk(root, DefaultLimits(), func(File) error { calls++; return stop })
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("err %v after %d calls, want the callback's error after 1", err, calls)
	}
}

func TestDefaultLimits(t *testing.T) {
	l := DefaultLimits()
	if l.MaxFileSize != 1<<20 || l.MaxEntries != 20000 || l.MaxDepth != 64 {
		t.Fatalf("limits %+v", l)
	}
	want := []string{".git", ".fastassert", ".worktrees", "node_modules", ".venv", "venv", "dist", "build"}
	if !reflect.DeepEqual(l.Skip, want) {
		t.Fatalf("skip %v, want %v", l.Skip, want)
	}
}

func TestWalkMissingRoot(t *testing.T) {
	if _, err := Walk(filepath.Join(t.TempDir(), "nope"), DefaultLimits(), func(File) error { return nil }); err == nil {
		t.Fatal("walking a missing root must fail")
	}
}
