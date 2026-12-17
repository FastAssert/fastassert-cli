package lock

import (
	"reflect"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// TestNames (cli#46): the base lockfile is kept as its names only, the part the gate reads from
// the base: its roles, and per file its role, view and tool names in lockfile order. Prompts,
// resources, evidence, schemas and descriptions are not kept, so a base at the value cap costs
// little next to HEAD's tree.
func TestNames(t *testing.T) {
	tool := func(name string) any {
		return map[string]any{"name": name, "description": "d", "inputSchema": map[string]any{"type": "object"}}
	}
	l := &Lock{
		Method: surface.MethodTest,
		Roles:  []string{"viewer", "admin"},
		Files: []*surface.File{
			{Role: "viewer", Tools: []any{tool("read"), tool("list")}},
			{Role: "viewer", View: "beta", Prompts: []any{map[string]any{"name": "p"}}},           // prompts only
			{Role: "admin", Evidence: []surface.Evidence{{RuleID: "r", Kind: "tools", Key: "k"}}}, // evidence only
			{Role: "admin", View: "ops", Tools: []any{
				tool("delete"),
				"not a map",                     // a hostile entry: no name
				map[string]any{"name": 7.0},     // a name that is not a string
				map[string]any{"name": "write"}, // a name only
			}},
			{Role: "admin", View: "empty"}, // a blank file
		},
	}
	want := &Names{
		Roles: []string{"viewer", "admin"},
		Files: []NamesFile{
			{Role: "viewer", Tools: []string{"read", "list"}},
			{Role: "viewer", View: "beta"},
			{Role: "admin"},
			{Role: "admin", View: "ops", Tools: []string{"delete", "", "", "write"}},
			{Role: "admin", View: "empty"},
		},
	}
	if got := l.Names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Names() =\n%#v\nwant\n%#v", got, want)
	}
	if (*Lock)(nil).Names() != nil {
		t.Fatal("a nil lockfile must give nil names")
	}
	// A base with no roles is still a base: Roles is empty, not nil, when the lockfile's is.
	if n := (&Lock{Roles: []string{}}).Names(); n == nil || n.Roles == nil {
		t.Fatalf("Names() of a lockfile with an empty roles list = %#v", n)
	}
}
