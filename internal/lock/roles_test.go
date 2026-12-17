package lock

import (
	"slices"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// TestRemovedRoles (cli#55): the roles of base, in base order, in scope, that head's roles lack;
// nil when either lockfile is nil. The gate's reason lines and MCP02.roles.role-removed share it.
func TestRemovedRoles(t *testing.T) {
	mk := func(roles ...string) *Lock { return &Lock{Method: surface.MethodTest, Roles: roles} }
	for _, c := range []struct {
		name       string
		base, head *Lock
		scope      []string
		want       []string
	}{
		{"one removed", mk("viewer", "admin"), mk("viewer"), nil, []string{"admin"}},
		{"out of scope", mk("viewer", "admin"), mk("viewer"), []string{"viewer"}, nil},
		{"in scope", mk("viewer", "admin"), mk("viewer"), []string{"admin"}, []string{"admin"}},
		{"base order", mk("c", "a", "b"), mk(), nil, []string{"c", "a", "b"}},
		{"none removed", mk("viewer"), mk("admin", "viewer"), nil, nil},
		{"nil base", nil, mk("viewer"), nil, nil},
		{"nil head", mk("viewer"), nil, nil, nil},
		{"both nil", nil, nil, []string{"viewer"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := RemovedRoles(c.base.Names(), c.head, c.scope); !slices.Equal(got, c.want) {
				t.Fatalf("RemovedRoles = %q, want %q", got, c.want)
			}
		})
	}
}

// TestRolesLine: the line of the top-level roles key in a lockfile from Read; 0 for one built
// by hand.
func TestRolesLine(t *testing.T) {
	b := golden(t, "two-roles")
	l, err := Read(b)
	if err != nil {
		t.Fatal(err)
	}
	n := l.RolesLine()
	if n == 0 || lineText(t, b, n) != `  "roles": [` {
		t.Fatalf("RolesLine = %d", n)
	}
	if (&Lock{Method: surface.MethodTest, Roles: []string{"viewer"}}).RolesLine() != 0 {
		t.Fatal("a Lock that was not read has no roles line")
	}
}

// TestEntryLines: the per-file lookup (cli#55, one locate per file instead of one per finding)
// gives each entry the line of its own "{", in increasing order, and 0 for a key, file or kind
// it lacks. TestLineIndex pins EntryLine, which is built on it.
func TestEntryLines(t *testing.T) {
	for _, name := range goldenNames {
		b := golden(t, name)
		l, err := Read(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"tools", "prompts", "resources"} {
			for _, f := range l.Files {
				lines := l.EntryLines(kind, f.Role, f.View)
				prev := 0
				for _, e := range fileEntries(f, kind) {
					m, _ := e.(map[string]any)
					n := lines(EntryKey(kind, m))
					if n <= prev || lineText(t, b, n) != "    {" {
						t.Errorf("%s %s %s/%s: line %d after %d", name, kind, f.Role, f.View, n, prev)
					}
					prev = n
				}
				if lines("\x00no such key") != 0 {
					t.Errorf("%s %s: a missing key has a line", name, kind)
				}
			}
			if l.EntryLines(kind, "ghost", "default")("a") != 0 {
				t.Errorf("%s: a missing file has lines", name)
			}
		}
		if l.EntryLines("bogus", l.Roles[0], "default")("a") != 0 {
			t.Errorf("%s: a bogus kind has lines", name)
		}
	}
	if (&Lock{Roles: []string{"viewer"}}).EntryLines("tools", "viewer", "default")("a") != 0 {
		t.Error("a Lock that was not read has no lines")
	}
}
