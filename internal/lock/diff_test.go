package lock

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

var diffCases = []string{
	"no-change", "nil-lock", "tools", "schema-changed", "empty-arrays", "prompts-resources",
	"roles", "roles-reordered", "roles-run-order", "roles-lock-vs-lock", "empty-vs-absent",
	"view-added", "partial-run", "partial-run-scoped", "partial-run-scoped-tolerant", "scoped", "scoped-new-role", "method-server", "server-absent-run",
	"server-added", "protocol-versions", "evidence", "evidence-same-tuple",
}

type diffCase struct {
	lock     *Lock
	set      *surface.Set
	scope    []string
	tolerate bool
	lockText string
}

func (c diffCase) opt() DiffOptions {
	return DiffOptions{Scope: c.scope, TolerateMissingViews: c.tolerate}
}

// loadDiffCase reads testdata/diff/<name>: lock (absent = no lockfile), then either head.lock
// (the set is that lockfile's Set) or surface/*.json (a run), an optional scope.txt, and an
// optional empty file tolerate (DiffOptions.TolerateMissingViews). With
// -update the inputs are rewritten in canonical form first.
func loadDiffCase(t *testing.T, name string) diffCase {
	t.Helper()
	dir := filepath.Join("testdata", "diff", name)
	canonical := func(p string) ([]byte, bool) {
		b, err := os.ReadFile(p) //nolint:gosec // G304: fixed testdata path
		if errors.Is(err, os.ErrNotExist) {
			return nil, false
		}
		if err != nil {
			t.Fatal(err)
		}
		if *update {
			if b, err = canon.CanonicalLock(b); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			if err = os.WriteFile(p, b, 0o600); err != nil { //nolint:gosec // G703: fixed testdata path
				t.Fatal(err)
			}
		}
		return b, true
	}
	var c diffCase
	if b, ok := canonical(filepath.Join(dir, "lock")); ok {
		l, err := Read(b)
		if err != nil {
			t.Fatalf("%s lock: %v", name, err)
		}
		c.lock, c.lockText = l, string(b)
	}
	if b, ok := canonical(filepath.Join(dir, "head.lock")); ok {
		h, err := Read(b)
		if err != nil {
			t.Fatalf("%s head.lock: %v", name, err)
		}
		c.set = h.Set()
	} else {
		paths, _ := filepath.Glob(filepath.Join(dir, "surface", "*.json"))
		if len(paths) == 0 {
			t.Fatalf("%s: no head.lock and no surface files", name)
		}
		slices.Sort(paths)
		var files []*surface.File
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
			files = append(files, f)
		}
		var err error
		if c.set, err = surface.Merge(files); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "scope.txt")); err == nil { //nolint:gosec // G304: fixed testdata path
		c.scope = strings.Fields(string(b))
		if c.scope == nil {
			c.scope = []string{}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "tolerate")); err == nil {
		c.tolerate = true
	}
	return c
}

func dumpChanges(cs []Change) string {
	var b strings.Builder
	for _, c := range cs {
		fmt.Fprintf(&b, "%s role=%q view=%q key=%q fields=%q line=%d", c.Kind, c.Role, c.View, c.Key, c.Fields, c.LockLine)
		if e, ok := c.Old.(surface.Evidence); ok {
			fmt.Fprintf(&b, " old=%q,%q,%q", e.RuleID, e.Kind, e.Digest)
		}
		if e, ok := c.New.(surface.Evidence); ok {
			fmt.Fprintf(&b, " new=%q,%q,%q", e.RuleID, e.Kind, e.Digest)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestDiffGolden(t *testing.T) {
	for _, name := range diffCases {
		t.Run(name, func(t *testing.T) {
			c := loadDiffCase(t, name)
			got := dumpChanges(Diff(c.lock, c.set, c.opt()))
			out := filepath.Join("testdata", "diff", name, "changes.txt")
			if *update {
				if err := os.WriteFile(out, []byte(got), 0o600); err != nil { //nolint:gosec // G703: fixed testdata path
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(out) //nolint:gosec // G304: fixed testdata path
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("changes differ\n got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// diffLineText returns the trimmed text of line n and the next three lines, joined with " | ".
func diffLineText(raw string, n int) string {
	lines := strings.Split(raw, "\n")
	if n < 1 || n > len(lines) {
		return "<out of range>"
	}
	end := min(n+3, len(lines))
	parts := make([]string, 0, 4)
	for _, ln := range lines[n-1 : end] {
		parts = append(parts, strings.TrimSpace(ln))
	}
	return strings.Join(parts, " | ")
}

func TestDiffLockLines(t *testing.T) {
	tests := []struct {
		name, kind, role, key string
		want                  string // the anchor line, then the lines after it, as a prefix
	}{
		{"tools", "tool-changed", "viewer", "a", `{ | "role": "viewer", | "view": "default", | "name": "a",`},
		{"tools", "tool-added", "viewer", "b", `{ | "role": "viewer", | "view": "default", | "name": "c",`},
		{"tools", "tool-removed", "viewer", "c", `{ | "role": "viewer", | "view": "default", | "name": "c",`},
		{"tools", "tool-added", "viewer", "g", `{ | "role": "viewer", | "view": "default", | "name": "h",`},
		{"tools", "tool-added", "admin", "z", `],`},
		{"tools", "tool-changed", "viewer", "e", `{ | "role": "viewer", | "view": "default", | "name": "e",`},
		{"empty-arrays", "tool-added", "viewer", "a", `"tools": [],`},
		{"empty-arrays", "prompt-added", "viewer", "p", `"prompts": [],`},
		{"empty-arrays", "resource-added", "viewer", "file:///r", `"resources": [],`},
		{"prompts-resources", "prompt-removed", "viewer", "p2", `{ | "role": "viewer", | "view": "default", | "name": "p2",`},
		{"prompts-resources", "prompt-added", "viewer", "p3", `],`},
		{"prompts-resources", "resource-changed", "viewer", "file:///t/{id}", `{ | "role": "viewer", | "view": "default", | "name": "t1",`},
		{"prompts-resources", "resource-removed", "viewer", "file:///r1", `{ | "role": "viewer", | "view": "default", | "name": "r1",`},
		{"roles", "role-added", "ops", "", `"roles": [ | "viewer", | "admin" | ],`},
		{"roles", "role-removed", "admin", "", `"admin" | ], | "tools": [ | {`},
		{"roles", "evidence-removed", "admin", "c", `{ | "role": "admin", | "view": "default", | "ruleId": "MCP03.poison.description-truncated",`},
		{"roles-reordered", "roles-reordered", "", "", `"roles": [ | "viewer", | "admin" | ],`},
		{"method-server", "method-changed", "", "", `"method": "test", | "server": { | "name": "demo", | "protocolVersions": [`},
		{"method-server", "server-changed", "", "", `"server": { | "name": "demo", | "protocolVersions": [ | "2025-03-26"`},
		{"server-added", "server-changed", "", "", `"roles": [ | "viewer" | ], | "tools": [`},
		{"evidence", "evidence-removed", "viewer", "b", `{ | "role": "viewer", | "view": "default", | "ruleId": "MCP03.poison.description-truncated",`},
		{"evidence", "evidence-added", "viewer", "z", `{ | "role": "admin", | "view": "default", | "ruleId": "MCP03.poison.description-truncated",`},
		{"evidence", "evidence-added", "viewer", "", `{ | "role": "admin", | "view": "default", | "ruleId": "MCP03.poison.description-truncated",`},
		{"evidence-same-tuple", "evidence-removed", "viewer", "a", `{ | "role": "viewer", | "view": "default", | "ruleId": "MCP03.poison.description-truncated",`},
		{"view-added", "tool-added", "viewer", "r", `],`},
	}
	for _, tc := range tests {
		t.Run(tc.name+"/"+tc.kind+"/"+tc.key, func(t *testing.T) {
			c := loadDiffCase(t, tc.name)
			var hit *Change
			for _, ch := range Diff(c.lock, c.set, c.opt()) {
				if ch.Kind == tc.kind && ch.Role == tc.role && ch.Key == tc.key {
					hit = &ch
					break
				}
			}
			if hit == nil {
				t.Fatalf("no %s for %s %q", tc.kind, tc.role, tc.key)
			}
			if strings.HasPrefix(tc.kind, "evidence-") {
				e, _ := cmp.Or(hit.Old, hit.New).(surface.Evidence)
				wantRule := "MCP03.poison.description-truncated"
				if tc.key == "" {
					wantRule = surface.RulePaginationUnbounded
				}
				if e.RuleID != wantRule || e.Key != tc.key {
					t.Fatalf("evidence payload %#v, want rule %q key %q", e, wantRule, tc.key)
				}
			}
			if got := diffLineText(c.lockText, hit.LockLine); !strings.HasPrefix(got, tc.want) {
				t.Fatalf("line %d reads %q, want prefix %q", hit.LockLine, got, tc.want)
			}
		})
	}
	t.Run("evidence-same-tuple removes the item with digest 2", func(t *testing.T) {
		c := loadDiffCase(t, "evidence-same-tuple")
		for _, ch := range Diff(c.lock, c.set, DiffOptions{}) {
			if ch.Kind != "evidence-removed" {
				continue
			}
			if o, ok := ch.Old.(surface.Evidence); !ok || o.RuleID != "MCP03.poison.description-truncated" || o.Digest != fmt.Sprintf("sha256:%064x", 2) {
				t.Fatalf("Old = %#v", ch.Old)
			}
			lines := strings.Split(c.lockText, "\n")
			if !strings.Contains(strings.Join(lines[ch.LockLine-1:ch.LockLine+6], "\n"), fmt.Sprintf("%064x", 2)) {
				t.Fatalf("anchor line %d is not the item with digest 2", ch.LockLine)
			}
		}
	})
	t.Run("nil lock has no lines", func(t *testing.T) {
		c := loadDiffCase(t, "nil-lock")
		for _, ch := range Diff(nil, c.set, DiffOptions{}) {
			if ch.LockLine != 0 {
				t.Fatalf("%s has line %d", ch.Kind, ch.LockLine)
			}
		}
	})
}

func TestDiffCosmetic(t *testing.T) {
	c := loadDiffCase(t, "tools")
	got := map[string]bool{}
	for _, ch := range Diff(c.lock, c.set, DiffOptions{}) {
		if ch.Kind == "tool-changed" {
			got[ch.Key] = IsCosmetic(ch)
		}
	}
	want := map[string]bool{"a": false, "e": false, "h": true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("cosmetic = %v, want %v", got, want)
	}
	c = loadDiffCase(t, "schema-changed")
	for _, ch := range Diff(c.lock, c.set, DiffOptions{}) {
		if IsCosmetic(ch) {
			t.Fatalf("a changed property type is cosmetic: %+v", ch)
		}
	}
	m := func(desc string) map[string]any {
		return map[string]any{"name": "t", "description": desc, "inputSchema": map[string]any{"type": "string"}}
	}
	for _, tc := range []struct {
		name string
		c    Change
		want bool
	}{
		{"same schema, new description", Change{Kind: "tool-changed", Old: m("a"), New: m("b")}, false},
		{"identical", Change{Kind: "tool-changed", Old: m("a"), New: m("a")}, true},
		{"nil old", Change{Kind: "tool-changed", New: m("a")}, false},
		{"nil new", Change{Kind: "tool-changed", Old: m("a")}, false},
		{"not maps", Change{Kind: "tool-changed", Old: "x", New: "x"}, false},
		{"added", Change{Kind: "tool-added", Old: m("a"), New: m("a")}, false},
		{"schema key dropped", Change{Kind: "tool-changed", Old: m("a"), New: map[string]any{"name": "t", "description": "a"}}, false},
		{"schema removed on both", Change{Kind: "tool-changed", Old: map[string]any{"name": "t"}, New: map[string]any{"name": "t"}}, true},
	} {
		if got := IsCosmetic(tc.c); got != tc.want {
			t.Errorf("%s: IsCosmetic = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDiffIgnoresProtocolVersions(t *testing.T) {
	c := loadDiffCase(t, "protocol-versions")
	if got := Diff(c.lock, c.set, DiffOptions{}); len(got) != 0 {
		t.Fatalf("protocolVersions produced changes: %+v", got)
	}
	if c.lock.Server.ProtocolVersions[0] == c.set.ProtocolVersions[0] {
		t.Fatal("fixture does not differ in protocolVersions")
	}
}

func kinds(cs []Change) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Kind + ":" + c.Role + ":" + c.Key
	}
	return out
}

func TestDiffScoped(t *testing.T) {
	c := loadDiffCase(t, "scoped")
	got := kinds(Diff(c.lock, c.set, c.opt()))
	if want := []string{"tool-removed:viewer:a", "tool-added:viewer:b"}; !slices.Equal(got, want) {
		t.Fatalf("scoped to viewer: %v, want %v", got, want)
	}
	got = kinds(Diff(c.lock, c.set, DiffOptions{}))
	if want := []string{"role-removed:admin:", "tool-removed:viewer:a", "tool-added:viewer:b", "tool-removed:admin:c"}; !slices.Equal(got, want) {
		t.Fatalf("unscoped: %v, want %v", got, want)
	}
	if got := Diff(c.lock, c.set, DiffOptions{Scope: []string{}}); len(got) != 0 {
		t.Fatalf("empty scope compares roles: %v", kinds(got))
	}
	c = loadDiffCase(t, "scoped-new-role")
	got = kinds(Diff(c.lock, c.set, c.opt()))
	if want := []string{"role-added:admin:", "tool-added:admin:c"}; !slices.Equal(got, want) {
		t.Fatalf("scoped to a new role: %v, want %v", got, want)
	}
}

// TestDiffScopedDropsView: a scoped run that omits a view of a scoped role reports
// it removed unless the caller opts in to TolerateMissingViews, so in CI, with the scope equal
// to the base's roles, the gate fails.
func TestDiffScopedDropsView(t *testing.T) {
	c := loadDiffCase(t, "partial-run-scoped")
	got := Diff(c.lock, c.set, DiffOptions{Scope: c.scope})
	if want := []string{"tool-removed:viewer:r"}; !slices.Equal(kinds(got), want) {
		t.Fatalf("strict scoped diff: %v, want %v", kinds(got), want)
	}
	gate := Gate(GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: c.scope, BaseRoles: c.lock.Roles, Changes: got})
	if gate.Exit != 1 || gate.Status != StatusChanged {
		t.Fatalf("CI gate on a dropped view: %+v", gate)
	}
	if got := Diff(c.lock, c.set, DiffOptions{Scope: c.scope, TolerateMissingViews: true}); len(got) != 0 {
		t.Fatalf("tolerant scoped diff: %v", kinds(got))
	}
	// Without a scope the same run is strict as well.
	if got := kinds(Diff(c.lock, c.set, DiffOptions{})); !slices.Equal(got, []string{"tool-removed:viewer:r"}) {
		t.Fatalf("unscoped: %v", got)
	}
}

func TestDiffLocks(t *testing.T) {
	c := loadDiffCase(t, "roles-lock-vs-lock")
	got := kinds(Diff(c.lock, c.set, DiffOptions{}))
	if want := []string{"role-removed:admin:", "tool-removed:admin:c"}; !slices.Equal(got, want) {
		t.Fatalf("base vs head: %v, want %v", got, want)
	}
	// A view that vanished from a head lockfile is removed, though a partial run keeps it.
	base := loadDiffCase(t, "partial-run").lock
	head := &Lock{Method: surface.MethodTest, Server: &Server{Name: "demo"}, Roles: []string{"viewer"},
		Files: []*surface.File{{Role: "viewer", View: "default", Tools: []any{map[string]any{"name": "a", "description": "d a", "inputSchema": map[string]any{"type": "object"}}}}}}
	b, err := Encode(head)
	if err != nil {
		t.Fatal(err)
	}
	hl, err := Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := kinds(Diff(base, hl.Set(), DiffOptions{})), []string{"tool-removed:viewer:r"}; !slices.Equal(got, want) {
		t.Fatalf("vanished view: %v, want %v", got, want)
	}
}

func rolesOf(s *surface.Set) []string {
	out := []string{}
	for _, f := range s.Files {
		if !slices.Contains(out, f.Role) {
			out = append(out, f.Role)
		}
	}
	return out
}

// TestUpdateConverges: after Update, the lockfile has no difference from the run (L7, G8).
func TestUpdateConverges(t *testing.T) {
	for _, name := range updateCases {
		t.Run(name, func(t *testing.T) {
			c := loadUpdateCase(t, name)
			u, _, err := Update(c.old, c.set, c.roles)
			if err != nil {
				t.Fatal(err)
			}
			b, err := Encode(u)
			if err != nil {
				t.Fatal(err)
			}
			l, err := Read(b)
			if err != nil {
				t.Fatal(err)
			}
			if got := Diff(l, c.set, DiffOptions{Scope: rolesOf(c.set)}); len(got) != 0 {
				t.Fatalf("Diff after Update is not empty: %v", kinds(got))
			}
			// Only roles absent from the run are kept, so a nil scope sees just those.
			for _, ch := range Diff(l, c.set, DiffOptions{}) {
				if ch.Role != "" && slices.Contains(rolesOf(c.set), ch.Role) {
					t.Fatalf("nil-scope Diff after Update reports a role of the run: %v", kinds([]Change{ch}))
				}
			}
		})
	}
}

func TestDiffNilSet(t *testing.T) {
	if got := Diff(nil, nil, DiffOptions{}); got != nil {
		t.Fatalf("Diff(nil, nil) = %v", got)
	}
	l := loadDiffCase(t, "no-change").lock
	got := kinds(Diff(l, nil, DiffOptions{}))
	want := []string{"method-changed::", "server-changed::", "role-removed:viewer:", "role-removed:admin:", "tool-removed:viewer:a", "tool-removed:viewer:b", "tool-removed:admin:c"}
	if !slices.Equal(got, want) {
		t.Fatalf("nil set: %v, want %v", got, want)
	}
	if got := kinds(Diff(l, nil, DiffOptions{Scope: []string{}})); !slices.Equal(got, []string{"method-changed::", "server-changed::"}) {
		t.Fatalf("nil set, empty scope: %v", got)
	}
}

func FuzzDiff(f *testing.F) {
	type lockBytes struct {
		l   *Lock
		raw []byte
	}
	var locks []lockBytes
	for _, name := range diffCases {
		dir := filepath.Join("testdata", "diff", name)
		if b, err := os.ReadFile(filepath.Join(dir, "lock")); err == nil { //nolint:gosec // G304: fixed testdata path
			l, err := Read(b)
			if err != nil {
				f.Fatal(err)
			}
			locks = append(locks, lockBytes{l, b})
		}
	}
	for i, name := range diffCases {
		paths, _ := filepath.Glob(filepath.Join("testdata", "diff", name, "surface", "*.json"))
		for _, p := range paths {
			b, err := os.ReadFile(p) //nolint:gosec // G304: fixed testdata path
			if err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(i), b)
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, b []byte) {
		file, err := surface.Decode(b)
		if err != nil {
			return
		}
		set, err := surface.Merge([]*surface.File{file})
		if err != nil {
			return
		}
		lb := locks[int(which)%len(locks)]
		maxLine := bytes.Count(lb.raw, []byte("\n"))
		for _, scope := range [][]string{nil, {file.Role}, {}} {
			for _, tolerate := range []bool{false, true} {
				for _, c := range Diff(lb.l, set, DiffOptions{Scope: scope, TolerateMissingViews: tolerate}) {
					if c.LockLine < 1 || c.LockLine > maxLine {
						t.Fatalf("%s: line %d outside 1..%d", c.Kind, c.LockLine, maxLine)
					}
				}
			}
		}
		_ = Diff(nil, set, DiffOptions{})
	})
}
