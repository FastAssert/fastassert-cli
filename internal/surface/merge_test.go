package surface

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func withServer(f *File, name, ver, proto string) *File {
	f.Server = &Server{name, ver, proto}
	return f
}

func TestMerge(t *testing.T) {
	t.Run("duplicate role and view", func(t *testing.T) {
		_, err := Merge([]*File{sampleFile("viewer", "default"), sampleFile("viewer", "default")})
		wantMergeErr(t, err, `"viewer"`)
	})
	t.Run("two run IDs", func(t *testing.T) {
		b := sampleFile("admin", "default")
		b.RunID = "run-2"
		_, err := Merge([]*File{sampleFile("viewer", "default"), b})
		wantMergeErr(t, err, `"run-1"`, `"run-2"`)
	})
	t.Run("two methods", func(t *testing.T) {
		b := sampleFile("admin", "default")
		b.Method = MethodDump
		_, err := Merge([]*File{sampleFile("viewer", "default"), b})
		wantMergeErr(t, err, `"test"`, `"dump"`)
	})
	t.Run("two server names", func(t *testing.T) {
		a := withServer(sampleFile("viewer", "default"), "one", "1", "2025-06-18")
		b := withServer(sampleFile("admin", "default"), "two", "1", "2025-06-18")
		_, err := Merge([]*File{a, b})
		wantMergeErr(t, err, `"one"`, `"two"`)
	})
	t.Run("roles differing by case", func(t *testing.T) {
		_, err := Merge([]*File{sampleFile("Admin", "default"), sampleFile("admin", "default")})
		wantMergeErr(t, err, `"Admin"`, `"admin"`)
	})
	t.Run("views differing by case", func(t *testing.T) {
		_, err := Merge([]*File{sampleFile("viewer", "Repos"), sampleFile("viewer", "repos")})
		wantMergeErr(t, err, `"viewer@Repos"`, `"viewer@repos"`)
	})
	t.Run("zero files", func(t *testing.T) {
		_, err := Merge(nil)
		wantMergeErr(t, err, "no surface files")
	})
	t.Run("nil file", func(t *testing.T) {
		_, err := Merge([]*File{nil})
		wantMergeErr(t, err, "nil")
	})
	t.Run("server optional", func(t *testing.T) {
		a := sampleFile("viewer", "default")
		b := withServer(sampleFile("admin", "default"), "srv", "1.0", "2025-06-18")
		for _, order := range [][]*File{{a, b}, {b, a}} {
			s, err := Merge(order)
			if err != nil {
				t.Fatal(err)
			}
			if s.Server == nil || s.Server.Name != "srv" {
				t.Fatalf("server = %+v", s.Server)
			}
		}
		s, err := Merge([]*File{a})
		if err != nil || s.Server != nil {
			t.Fatalf("server = %+v, %v", s.Server, err)
		}
	})
	t.Run("protocol versions sorted and deduplicated", func(t *testing.T) {
		mk := func(role, proto string) *File { return withServer(sampleFile(role, "default"), "srv", "1", proto) }
		a, b, c := mk("a", "2025-06-18"), mk("b", "2024-11-05"), mk("c", "2025-06-18")
		want := []string{"2024-11-05", "2025-06-18"}
		for _, order := range [][]*File{{a, b, c}, {c, b, a}, {b, a, c}} {
			s, err := Merge(order)
			if err != nil || !reflect.DeepEqual(s.ProtocolVersions, want) {
				t.Fatalf("versions = %v, %v", s.ProtocolVersions, err)
			}
		}
		s, _ := Merge([]*File{sampleFile("a", "default")})
		if len(s.ProtocolVersions) != 0 {
			t.Fatalf("versions = %v", s.ProtocolVersions)
		}
	})
	t.Run("cap is per view", func(t *testing.T) {
		a, b := sampleFile("viewer", "default"), sampleFile("viewer", "repos")
		for i := range 3000 {
			a.Tools = append(a.Tools, map[string]any{"name": fmt.Sprint("a", i)})
		}
		for i := range 2001 {
			b.Tools = append(b.Tools, map[string]any{"name": fmt.Sprint("b", i)})
		}
		s, err := Merge([]*File{a, b})
		if err != nil || len(s.Files) != 2 || s.RunID != "run-1" || s.Method != MethodTest {
			t.Fatalf("%v %+v", err, s)
		}
	})
}

func wantMergeErr(t *testing.T, err error, parts ...string) {
	t.Helper()
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Fatalf("error %q lacks %q", err, p)
		}
	}
}

func TestEntriesSorted(t *testing.T) {
	b := sampleFile("viewer", "repos")
	b.Tools = []any{map[string]any{"name": "z"}, map[string]any{"name": "a"}}
	b.Prompts = []any{map[string]any{"name": "p"}}
	b.Resources = []any{
		map[string]any{"uriTemplate": "file:///{x}"},
		map[string]any{"uri": "file:///b", "uriTemplate": "ignored"},
		map[string]any{"uri": "file:///a"},
		"not an object",
	}
	a := sampleFile("viewer", "default")
	a.Tools = []any{map[string]any{"name": "m"}}
	c := sampleFile("admin", "default")
	c.Tools = []any{map[string]any{"name": "x"}}
	s, err := Merge([]*File{b, c, a}) // role order: viewer, admin
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range s.Entries() {
		got = append(got, strings.Join([]string{e.Kind, e.Role, e.View, e.Key}, "|"))
	}
	want := []string{
		"tools|viewer|default|m",
		"tools|viewer|repos|a",
		"tools|viewer|repos|z",
		"tools|admin|default|x",
		"prompts|viewer|repos|p",
		"resources|viewer|repos|file:///a",
		"resources|viewer|repos|file:///b",
		"resources|viewer|repos|file:///{x}",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if s.Entries()[0].Value["name"] != "m" {
		t.Fatalf("value = %v", s.Entries()[0].Value)
	}
}

func TestMergeLeavesRolesNil(t *testing.T) {
	f := &File{Method: MethodTest, Role: "viewer", View: DefaultView, RunID: "r1", Producer: Producer{"p", "1"}}
	s, err := Merge([]*File{f})
	if err != nil {
		t.Fatal(err)
	}
	if s.Roles != nil {
		t.Fatalf("a run has no declared role order, got %v", s.Roles)
	}
}
