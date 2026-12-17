package lock

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

var updateCases = []string{
	"first-one-role", "first-two-roles", "new-tool-other-role-kept", "role-dropped",
	"partial-run-drops-view", "method-change", "server-present", "server-absent",
	"evidence-replaced", "role-reorder", "empty-role-file", "method-change-partial",
}

// looseFile is the hand-written form of a surface file in testdata; -update rewrites it in
// the canonical form surface.Decode reads.
type looseFile struct {
	Method    string `json:"method"`
	Role      string `json:"role"`
	View      string `json:"view"`
	Server    *struct{ Name, Version, ProtocolVersion string }
	Tools     []any                                        `json:"tools"`
	Prompts   []any                                        `json:"prompts"`
	Resources []any                                        `json:"resources"`
	Evidence  []struct{ RuleID, Kind, Key, Digest string } `json:"evidence"`
}

func (lf *looseFile) file() *surface.File {
	f := &surface.File{Method: surface.Method(lf.Method), Role: lf.Role, View: lf.View, RunID: "run1",
		Producer: surface.Producer{Name: "test", Version: "1"}, Tools: lf.Tools, Prompts: lf.Prompts, Resources: lf.Resources}
	if f.View == "" {
		f.View = surface.DefaultView
	}
	if lf.Server != nil {
		f.Server = &surface.Server{Name: lf.Server.Name, Version: lf.Server.Version, ProtocolVersion: lf.Server.ProtocolVersion}
	}
	for _, e := range lf.Evidence {
		f.Evidence = append(f.Evidence, surface.Evidence{RuleID: e.RuleID, Kind: e.Kind, Key: e.Key, Digest: e.Digest})
	}
	return f
}

type updateCase struct {
	old   *Lock
	set   *surface.Set
	roles []string
	files []*surface.File
}

func loadUpdateCase(t *testing.T, name string) updateCase {
	t.Helper()
	dir := filepath.Join("testdata", "update", name)
	var c updateCase
	if b, err := os.ReadFile(filepath.Join(dir, "old.lock")); err == nil { //nolint:gosec // G304: fixed testdata path
		if *update {
			if b, err = canon.CanonicalLock(b); err != nil {
				t.Fatalf("%s old.lock: %v", name, err)
			}
			if err = os.WriteFile(filepath.Join(dir, "old.lock"), b, 0o600); err != nil { //nolint:gosec // G703: fixed testdata path
				t.Fatal(err)
			}
		}
		if c.old, err = Read(b); err != nil {
			t.Fatalf("%s old.lock: %v", name, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	rb, err := os.ReadFile(filepath.Join(dir, "roles.txt")) //nolint:gosec // G304: fixed testdata path
	if err != nil {
		t.Fatal(err)
	}
	c.roles = strings.Fields(string(rb))
	paths, err := filepath.Glob(filepath.Join(dir, "surface", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("%s: no surface files (%v)", name, err)
	}
	slices.Sort(paths)
	for _, p := range paths {
		b, err := os.ReadFile(p) //nolint:gosec // G304: fixed testdata path
		if err != nil {
			t.Fatal(err)
		}
		if *update {
			var lf looseFile
			if json.Unmarshal(b, &lf) != nil {
				t.Fatalf("%s: not JSON", p)
			}
			if b, err = surface.Encode(lf.file()); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			if err = os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // G703: fixed testdata path
				t.Fatal(err)
			}
		}
		f, err := surface.Decode(b)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		c.files = append(c.files, f)
	}
	if c.set, err = surface.Merge(c.files); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return c
}

func TestUpdateGolden(t *testing.T) {
	for _, name := range updateCases {
		t.Run(name, func(t *testing.T) {
			c := loadUpdateCase(t, name)
			u, data, err := Update(c.old, c.set, c.roles)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Encode(u)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, got) {
				t.Fatal("the bytes Update returns are not Encode(u)")
			}
			out := filepath.Join("testdata", "update", name, "new.lock")
			if *update {
				if err := os.WriteFile(out, got, 0o600); err != nil { //nolint:gosec // G703: fixed testdata path
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(out) //nolint:gosec // G304: fixed testdata path
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("new.lock differs\n got:\n%s\nwant:\n%s", got, want)
			}
			back, err := Read(got)
			if err != nil {
				t.Fatalf("Read(Encode(u)): %v", err)
			}
			if again, _ := Encode(back); !bytes.Equal(again, want) {
				t.Fatalf("Read(Encode(u)) does not re-encode to the golden")
			}
		})
	}
}

// Reversing the order of the run's files, or of old's, changes no byte (R14, G13).
func TestUpdateReverseFileOrder(t *testing.T) {
	for _, name := range updateCases {
		t.Run(name, func(t *testing.T) {
			c := loadUpdateCase(t, name)
			want, _, err := Update(c.old, c.set, c.roles)
			if err != nil {
				t.Fatal(err)
			}
			wb, _ := Encode(want)
			rev := slices.Clone(c.files)
			slices.Reverse(rev)
			rs, err := surface.Merge(rev)
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := Update(c.old, rs, c.roles)
			if err != nil {
				t.Fatal(err)
			}
			if gb, _ := Encode(got); !bytes.Equal(gb, wb) {
				t.Fatalf("reversed run gives different bytes:\n%s\nvs\n%s", gb, wb)
			}
		})
	}
}

func TestUpdateDoesNotModifyInputs(t *testing.T) {
	c := loadUpdateCase(t, "new-tool-other-role-kept")
	before, _ := Encode(c.old)
	roles := slices.Clone(c.roles)
	if _, _, err := Update(c.old, c.set, c.roles); err != nil {
		t.Fatal(err)
	}
	if after, _ := Encode(c.old); !bytes.Equal(before, after) {
		t.Fatal("Update modified old")
	}
	if !slices.Equal(roles, c.roles) {
		t.Fatal("Update modified roles")
	}
}

func TestUpdateSemantics(t *testing.T) {
	t.Run("role dropped takes its views entries", func(t *testing.T) {
		c := loadUpdateCase(t, "role-dropped")
		u, _, err := Update(c.old, c.set, c.roles)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(u.Roles, []string{"viewer"}) || len(u.Views) != 0 { // admin's entry goes with the role, viewer's with its absent view
			t.Fatalf("roles %q views %v", u.Roles, u.Views)
		}
	})
	t.Run("a role in the run drops its other views", func(t *testing.T) {
		c := loadUpdateCase(t, "partial-run-drops-view")
		u, _, _ := Update(c.old, c.set, c.roles)
		if len(u.Files) != 1 || u.Files[0].View != "default" || len(u.Views) != 0 {
			t.Fatalf("files %+v views %v", u.Files, u.Views)
		}
	})
	t.Run("server absent", func(t *testing.T) {
		c := loadUpdateCase(t, "server-absent")
		if u, _, _ := Update(c.old, c.set, c.roles); u.Server != nil {
			t.Fatalf("server %+v", u.Server)
		}
	})
	t.Run("server taken from the run", func(t *testing.T) {
		c := loadUpdateCase(t, "server-present")
		u, _, _ := Update(c.old, c.set, c.roles)
		if u.Server == nil || u.Server.Name != "demo2" || !slices.Equal(u.Server.ProtocolVersions, []string{"2025-11-25"}) {
			t.Fatalf("server %+v", u.Server)
		}
	})
	t.Run("method change keeps nothing from old", func(t *testing.T) {
		c := loadUpdateCase(t, "method-change-partial")
		u, _, err := Update(c.old, c.set, c.roles)
		if err != nil {
			t.Fatal(err)
		}
		if len(u.Views) != 0 || len(u.Files) != 2 || len(u.Files[0].Tools) != 1 || len(u.Files[1].Tools)+len(u.Files[1].Evidence) != 0 {
			t.Fatalf("views %v files %+v", u.Views, u.Files)
		}
	})
	t.Run("method taken from the run", func(t *testing.T) {
		c := loadUpdateCase(t, "method-change")
		if u, _, _ := Update(c.old, c.set, c.roles); u.Method != surface.MethodDump {
			t.Fatalf("method %q", u.Method)
		}
	})
	t.Run("empty role file leaves the role declared with no entries", func(t *testing.T) {
		c := loadUpdateCase(t, "empty-role-file")
		u, _, _ := Update(c.old, c.set, c.roles)
		for _, f := range u.Files {
			if f.Role == "viewer" && len(f.Tools) != 0 {
				t.Fatalf("viewer kept %d tools", len(f.Tools))
			}
		}
		if !slices.Equal(u.Roles, []string{"viewer", "admin"}) {
			t.Fatalf("roles %q", u.Roles)
		}
	})
	t.Run("a role with nothing keeps an empty default file", func(t *testing.T) {
		c := loadUpdateCase(t, "first-one-role")
		u, _, err := Update(nil, c.set, []string{"viewer", "admin"})
		if err != nil {
			t.Fatal(err)
		}
		if len(u.Files) != 2 || u.Files[1].Role != "admin" || u.Files[1].View != surface.DefaultView {
			t.Fatalf("files %+v", u.Files)
		}
	})
}

func TestUpdateRoleErrors(t *testing.T) {
	c := loadUpdateCase(t, "first-two-roles")
	for _, tc := range []struct {
		name  string
		roles []string
		want  error
	}{
		{"run role missing", []string{"viewer"}, ErrRoleOrder},
		{"duplicate", []string{"viewer", "admin", "viewer"}, ErrRoleOrder},
		{"case collision", []string{"viewer", "admin", "Admin"}, ErrRoleOrder},
		{"invalid id", []string{"viewer", "admin", "a b"}, ErrInvalid},
		{"empty id", []string{"viewer", "admin", ""}, ErrInvalid},
		{"device name", []string{"viewer", "admin", "nul"}, ErrInvalid},
		{"empty", nil, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, data, err := Update(nil, c.set, tc.roles)
			var re *RoleError
			if u != nil || data != nil || !errors.Is(err, tc.want) || !errors.As(err, &re) {
				t.Fatalf("got %v, %v; want a *RoleError of class %v", u, err, tc.want)
			}
		})
	}
	if _, _, err := Update(nil, nil, []string{"a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil set: %v", err)
	}
	if _, _, err := Update(nil, &surface.Set{Files: []*surface.File{nil}}, []string{"a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil file: %v", err)
	}
	many := make([]string, maxRoles+1)
	for i := range many {
		many[i] = "r" + strings.Repeat("x", i/26+1) + string(rune('a'+i%26))
	}
	if _, _, err := Update(nil, &surface.Set{Method: surface.MethodTest}, many); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many roles: %v", err)
	}
	// A role name is quoted in the error, never raw.
	_, _, err := Update(nil, c.set, []string{"viewer", "ad\nmin"})
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("error %q", err)
	}
}

func TestUpdateRejectsBadResult(t *testing.T) {
	c := loadUpdateCase(t, "first-one-role")
	bad := *c.set
	bad.Method = "bogus"
	if _, _, err := Update(nil, &bad, c.roles); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}
