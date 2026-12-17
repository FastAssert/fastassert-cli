package surface

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func dumpFile(t testing.TB, role, runID string) []byte {
	t.Helper()
	_, b, err := BuildEncoded(MethodDump, role, DefaultView, runID, testProducer, nil,
		Pages{Tools: raws(toolsPage(tool("t_" + role)))})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// snapshot maps every path under dir (relative, slash form, symlinks not followed) to its
// content, a link target, or a marker for a directory.
func snapshot(t testing.TB, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			l, _ := os.Readlink(p)
			m[rel] = "link:" + l
		case fi.IsDir():
			m[rel] = "dir"
		default:
			b, _ := os.ReadFile(p) //nolint:gosec // test-owned temp path
			m[rel] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func same(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func wantPathCode(t *testing.T, err error, code int) {
	t.Helper()
	var pe *PathError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("err = %v, want PathError code %d", err, code)
	}
}

var subs = []struct{ sub, rel string }{{"surface", SurfaceDir}, {"crosscheck", CrosscheckDir}}

func TestReplaceDirRefusesHostileEntries(t *testing.T) {
	skipWindows(t)
	hostile := map[string]func(t *testing.T, d string){
		"foreign name": func(t *testing.T, d string) { _ = os.WriteFile(filepath.Join(d, "notes.txt"), []byte("n"), 0o600) },
		"subdirectory": func(t *testing.T, d string) { _ = os.Mkdir(filepath.Join(d, "sub.json"), 0o750) },
		"symlink": func(t *testing.T, d string) {
			_ = os.Symlink("old.json", filepath.Join(d, "link.json"))
		},
		"symlink temp": func(t *testing.T, d string) {
			_ = os.Symlink("old.json", filepath.Join(d, ".old.json.tmp-1"))
		},
		"dotfile": func(t *testing.T, d string) { _ = os.WriteFile(filepath.Join(d, ".hidden"), nil, 0o600) },
	}
	for _, s := range subs {
		for name, plant := range hostile {
			t.Run(s.sub+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				d := filepath.Join(dir, filepath.FromSlash(s.rel))
				if err := os.MkdirAll(d, 0o750); err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(filepath.Join(d, "old.json"), []byte("old"), 0o600)
				_ = os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte(`{"runId":"old"}`), 0o600)
				plant(t, d)
				before := snapshot(t, dir)
				runID := ""
				if s.sub == "surface" {
					runID = "dump-1"
				}
				got, err := ReplaceDir(dir, s.sub, map[string][]byte{"a.json": dumpFile(t, "a", "dump-1")}, runID)
				wantPathCode(t, err, 4)
				if got != nil {
					t.Fatalf("paths = %v on refusal", got)
				}
				if !same(before, snapshot(t, dir)) {
					t.Fatal("a refusal changed the tree")
				}
			})
		}
	}
}

func TestReplaceDirRefusesSymlinkedComponents(t *testing.T) {
	skipWindows(t)
	for _, s := range subs {
		t.Run(s.sub+"/.fastassert", func(t *testing.T) {
			dir := t.TempDir()
			other := t.TempDir()
			if err := os.Symlink(other, filepath.Join(dir, ".fastassert")); err != nil {
				t.Fatal(err)
			}
			_, err := ReplaceDir(dir, s.sub, map[string][]byte{"a.json": dumpFile(t, "a", "r")}, "")
			wantPathCode(t, err, 4)
			if es, _ := os.ReadDir(other); len(es) != 0 {
				t.Fatalf("wrote through the link: %v", es)
			}
		})
		t.Run(s.sub+"/sub", func(t *testing.T) {
			dir := t.TempDir()
			other := t.TempDir()
			_ = os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750)
			if err := os.Symlink(other, filepath.Join(dir, filepath.FromSlash(s.rel))); err != nil {
				t.Fatal(err)
			}
			_, err := ReplaceDir(dir, s.sub, map[string][]byte{"a.json": dumpFile(t, "a", "r")}, "")
			wantPathCode(t, err, 4)
			if es, _ := os.ReadDir(other); len(es) != 0 {
				t.Fatalf("wrote through the link: %v", es)
			}
		})
	}
	t.Run("surface/run.json symlink", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.Mkdir(filepath.Join(dir, ".fastassert"), 0o750)
		target := filepath.Join(t.TempDir(), "victim")
		_ = os.WriteFile(target, []byte("keep"), 0o600)
		_ = os.Symlink(target, filepath.Join(dir, RunMarker))
		_, err := ReplaceDir(dir, "surface", map[string][]byte{"a.json": dumpFile(t, "a", "r")}, "r")
		wantPathCode(t, err, 4)
		if b, _ := os.ReadFile(target); string(b) != "keep" { //nolint:gosec // test-owned temp path
			t.Fatal("victim changed")
		}
	})
}

func TestReplaceDirInvalidArguments(t *testing.T) {
	good := dumpFile(t, "a", "r")
	cases := []struct {
		name  string
		sub   string
		out   map[string][]byte
		runID string
	}{
		{"unknown sub", "other", map[string][]byte{"a.json": good}, ""},
		{"empty sub", "", map[string][]byte{"a.json": good}, ""},
		{"path name", "surface", map[string][]byte{"../a.json": good}, ""},
		{"slash name", "surface", map[string][]byte{"x/a.json": good}, ""},
		{"no suffix", "surface", map[string][]byte{"a": good}, ""},
		{"bad id", "surface", map[string][]byte{"a b.json": good}, ""},
		{"device name", "surface", map[string][]byte{"con.json": good}, ""},
		{"view name", "surface", map[string][]byte{"a@v.json": good}, ""},
		{"bad run id", "surface", map[string][]byte{"a.json": good}, "bad/id"},
		{"long run id", "surface", map[string][]byte{"a.json": good}, string(bytes.Repeat([]byte("a"), 65))},
		{"marker in crosscheck", "crosscheck", map[string][]byte{"a.json": good}, "r"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := ReplaceDir(dir, c.sub, c.out, c.runID)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if len(snapshot(t, dir)) != 1 {
				t.Fatalf("created files for invalid input: %v", snapshot(t, dir))
			}
		})
	}
}

func TestReplaceDirCaseClash(t *testing.T) {
	good := dumpFile(t, "a", "r")
	t.Run("two new names", func(t *testing.T) {
		dir := t.TempDir()
		_, err := ReplaceDir(dir, "surface", map[string][]byte{"Admin.json": good, "admin.json": good}, "r")
		wantPathCode(t, err, 2)
	})
	t.Run("existing differs in case", func(t *testing.T) {
		dir := t.TempDir()
		d := filepath.Join(dir, filepath.FromSlash(SurfaceDir))
		_ = os.MkdirAll(d, 0o750)
		if err := os.WriteFile(filepath.Join(d, "ADMIN.json"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(filepath.Join(d, "admin.json")); err == nil {
			t.Skip("case-insensitive file system")
		}
		before := snapshot(t, dir)
		_, err := ReplaceDir(dir, "surface", map[string][]byte{"admin.json": good}, "r")
		wantPathCode(t, err, 2)
		if !same(before, snapshot(t, dir)) {
			t.Fatal("a refusal changed the tree")
		}
	})
}

func TestReplaceDirReplaces(t *testing.T) {
	for _, s := range subs {
		t.Run(s.sub, func(t *testing.T) {
			dir := t.TempDir()
			d := filepath.Join(dir, filepath.FromSlash(s.rel))
			_ = os.MkdirAll(d, 0o750)
			_ = os.WriteFile(filepath.Join(d, "old.json"), []byte("old"), 0o600)
			_ = os.WriteFile(filepath.Join(d, ".old.json.tmp-123"), []byte("t"), 0o600)
			// the other mode's files and the marker, which a crosscheck must not touch
			other := filepath.Join(dir, ".fastassert", "surface")
			if s.sub == "surface" {
				other = filepath.Join(dir, ".fastassert", "crosscheck")
			}
			_ = os.MkdirAll(other, 0o750)
			_ = os.WriteFile(filepath.Join(other, "keep.json"), []byte("keep"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, RunMarker), []byte(`{"runId":"old"}`), 0o600)
			beforeOther := snapshot(t, other)
			markerBefore, _ := os.ReadFile(filepath.Join(dir, RunMarker)) //nolint:gosec // test-owned temp path

			out := map[string][]byte{"viewer.json": dumpFile(t, "viewer", "dump-9"), "admin.json": dumpFile(t, "admin", "dump-9")}
			runID := ""
			if s.sub == "surface" {
				runID = "dump-9"
			}
			got, err := ReplaceDir(dir, s.sub, out, runID)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{s.rel + "/admin.json", s.rel + "/viewer.json"}
			if runID != "" {
				want = append(want, RunMarker)
			}
			if !equalStrings(got, want) {
				t.Fatalf("paths = %v, want %v", got, want)
			}
			es, _ := os.ReadDir(d)
			var names []string
			for _, e := range es {
				names = append(names, e.Name())
			}
			sort.Strings(names)
			if !equalStrings(names, []string{"admin.json", "viewer.json"}) {
				t.Fatalf("dir = %v", names)
			}
			for n, b := range out {
				if g, _ := os.ReadFile(filepath.Join(d, n)); !bytes.Equal(g, b) { //nolint:gosec // test-owned temp path
					t.Fatalf("%s differs", n)
				}
			}
			if s.sub == "crosscheck" {
				if !same(beforeOther, snapshot(t, other)) {
					t.Fatal("crosscheck touched surface/")
				}
				if m, _ := os.ReadFile(filepath.Join(dir, RunMarker)); !bytes.Equal(m, markerBefore) { //nolint:gosec // test-owned temp path
					t.Fatal("crosscheck touched run.json")
				}
			} else {
				if !same(beforeOther, snapshot(t, other)) {
					t.Fatal("surface mode touched crosscheck/")
				}
				id, err := ReadRunMarker(dir)
				if err != nil || id != "dump-9" {
					t.Fatalf("marker = %q, %v", id, err)
				}
			}
		})
	}
}

func TestReplaceDirNoMarkerWhenNoRunID(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReplaceDir(dir, "surface", map[string][]byte{"a.json": dumpFile(t, "a", "r")}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, RunMarker)); !os.IsNotExist(err) {
		t.Fatalf("marker exists: %v", err)
	}
}

func TestReplaceDirSurfaceResultReads(t *testing.T) {
	dir := t.TempDir()
	out := map[string][]byte{"viewer.json": dumpFile(t, "viewer", "dump-5"), "admin.json": dumpFile(t, "admin", "dump-5")}
	if _, err := ReplaceDir(dir, "surface", out, "dump-5"); err != nil {
		t.Fatal(err)
	}
	fs, err := ReadDir(dir)
	if err != nil || len(fs) != 2 {
		t.Fatalf("ReadDir = %d, %v", len(fs), err)
	}
	set, err := Merge(fs)
	if err != nil || set.RunID != "dump-5" || set.Method != MethodDump {
		t.Fatalf("Merge = %+v, %v", set, err)
	}
	if id, err := ReadRunMarker(dir); err != nil || id != "dump-5" {
		t.Fatalf("marker = %q, %v", id, err)
	}
	// an empty replacement clears the directory
	if _, err := ReplaceDir(dir, "surface", map[string][]byte{}, "dump-6"); err != nil {
		t.Fatal(err)
	}
	if fs, err := ReadDir(dir); err != nil || len(fs) != 0 {
		t.Fatalf("ReadDir after empty = %d, %v", len(fs), err)
	}
}

func TestReplaceDirTooManyEntries(t *testing.T) {
	dir := t.TempDir()
	d := filepath.Join(dir, filepath.FromSlash(CrosscheckDir))
	_ = os.MkdirAll(d, 0o750)
	for i := 0; i <= maxDirEntries; i++ {
		_ = os.WriteFile(filepath.Join(d, "f"+itoa(i)+".json"), nil, 0o600)
	}
	_, err := ReplaceDir(dir, "crosscheck", map[string][]byte{"a.json": dumpFile(t, "a", "r")}, "")
	wantPathCode(t, err, 4)
	if es, _ := os.ReadDir(d); len(es) != maxDirEntries+1 {
		t.Fatalf("entries = %d", len(es))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestReplaceDirFailureLeavesGuardMarker(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReplaceDir(dir, "surface", map[string][]byte{"old.json": dumpFile(t, "old", "dump-1")}, "dump-1"); err != nil {
		t.Fatal(err)
	}
	replaceHook = func(name string) error {
		if name == "b.json" {
			return errors.New("injected")
		}
		return nil
	}
	defer func() { replaceHook = nil }()
	out := map[string][]byte{"a.json": dumpFile(t, "a", "dump-2"), "b.json": dumpFile(t, "b", "dump-2")}
	if _, err := ReplaceDir(dir, "surface", out, "dump-2"); err == nil {
		t.Fatal("want the injected error")
	}
	id, err := ReadRunMarker(dir)
	if err != nil || id != guardRunID {
		t.Fatalf("marker = %q, %v; want the guard", id, err)
	}
	fs, err := ReadDir(dir)
	if err != nil || len(fs) != 1 {
		t.Fatalf("leftovers = %d, %v", len(fs), err)
	}
	set, err := Merge(fs)
	if err != nil || set.Method != MethodDump {
		t.Fatalf("Merge = %+v, %v", set, err)
	}
	if id == set.RunID { // acceptRun refuses when the marker differs from the set's run ID
		t.Fatal("guard equals a file's run ID: lock --update would accept the partial set")
	}
	if ValidID(guardRunID) == false || len(guardRunID) == len("dump-")+16 {
		t.Fatal("guard must be a valid ID that cannot be a dump run ID")
	}
}
