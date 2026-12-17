package rolesrule

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

func pack(t testing.TB) rules.Pack {
	t.Helper()
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// absent marks a tool with no annotations at all.
type absentT struct{}

var absent = absentT{}

// tl is a tool named name; ann is the annotations value as received (absent: none).
func tl(name string, ann any) map[string]any {
	t := map[string]any{"name": name, "inputSchema": map[string]any{"type": "object"}}
	if ann != absent {
		t["annotations"] = ann
	}
	return t
}

// hint is annotations holding destructiveHint v as received.
func hint(v any) map[string]any { return map[string]any{"destructiveHint": v} }

func file(role, view string, tools ...map[string]any) *surface.File {
	f := &surface.File{Method: surface.MethodTest, Role: role, View: view}
	for _, t := range tools {
		f.Tools = append(f.Tools, t)
	}
	return f
}

func run(files ...*surface.File) *surface.Set {
	return &surface.Set{Method: surface.MethodTest, Files: files}
}

// lockOf is the lockfile lock --update writes for files under roles, read back so it has lines.
func lockOf(t testing.TB, roles []string, files ...*surface.File) *lock.Lock {
	t.Helper()
	_, data, err := lock.Update(nil, run(files...), roles)
	if err != nil {
		t.Fatal(err)
	}
	l, err := lock.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func cfg(roles ...string) *config.Config { return &config.Config{Roles: roles} }

func check(t testing.TB, in rules.Input) []report.Finding {
	t.Helper()
	fs, err := Check(in, pack(t))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// got is a finding as "<id short> <severity> <pointer> [<detail>]", sorted.
func got(fs []report.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s %s [%s]", strings.TrimPrefix(f.ID, "MCP02.roles."), f.Severity, f.Location.Pointer, f.Detail))
	}
	slices.Sort(out)
	return out
}

func want(t *testing.T, fs []report.Finding, w ...string) {
	t.Helper()
	slices.Sort(w)
	if g := got(fs); !slices.Equal(g, w) {
		t.Fatalf("findings\n got %q\nwant %q", g, w)
	}
}

// TestHostileManyTools (Review focus 3): 20 roles x 5,000 destructive tools. Each lower role
// gives one finding per tool (linear, no cap: tools are capped upstream and the text output
// shows 20 per rule), the top role none, in under 2 s.
func TestHostileManyTools(t *testing.T) {
	var roles []string
	var files []*surface.File
	for r := range 20 {
		role := fmt.Sprintf("r%02d", r)
		roles = append(roles, role)
		f := file(role, "default")
		for n := range 5000 {
			f.Tools = append(f.Tools, tl(fmt.Sprintf("delete_%d", n), absent))
		}
		files = append(files, f)
	}
	l := lockOf(t, roles, files...)
	in := rules.Input{Run: run(files...), Lock: l, Config: cfg(roles...)}
	start := time.Now()
	fs := check(t, in)
	d := time.Since(start)
	t.Logf("Check took %v", d)
	if d > 2*time.Second {
		t.Errorf("Check took %v, want under 2 s", d)
	}
	per := map[string]int{}
	for _, f := range fs {
		if f.ID != DestructiveVisibleLow || f.Severity != rules.Medium || f.Detail != "destructive-name" || f.Location.Line == 0 {
			t.Fatalf("finding %+v", f)
		}
		per[strings.SplitN(f.Location.Pointer, "/", 2)[0]]++
	}
	for _, role := range roles[:19] {
		if per[role] != 5000 {
			t.Errorf("%s: %d findings, want 5000", role, per[role])
		}
	}
	if per["r19"] != 0 || len(fs) != 19*5000 {
		t.Errorf("top role %d findings, total %d", per["r19"], len(fs))
	}
}

// TestHostileNames (Review focus 5): a name with bidi, ESC and newline. surface refuses such
// names, so this covers the code paths only: the pointer holds the raw name, and the text output
// holds no raw control or bidi character.
func TestHostileNames(t *testing.T) {
	bad := "delete_" + string(rune(0x202e)) + string(rune(0x1b)) + "[31m" + string(rune(10)) + "x"
	badRole := "gone" + string(rune(0x202e)) + string(rune(0x1b))
	fixRole := "fix: gone" // a removed role that spells our fix line
	in := rules.Input{
		Run:    run(file("viewer", "default", tl(bad, absent)), file("admin", "default")),
		Config: cfg("viewer", "admin"),
		Lock:   &lock.Lock{Method: surface.MethodTest, Roles: []string{"viewer", "admin"}},
		Base:   (&lock.Lock{Method: surface.MethodTest, Roles: []string{"viewer", "admin", badRole, fixRole}}).Names(),
		CI:     true,
	}
	fs := check(t, in)
	ptrs := map[string]bool{}
	for _, f := range fs {
		ptrs[f.Location.Pointer] = true
	}
	if !ptrs["viewer/"+bad] || !ptrs[badRole] || !ptrs[fixRole] || len(fs) != 3 {
		t.Fatalf("findings %+v", fs)
	}
	var b bytes.Buffer
	report.WriteText(&b, fs, rules.High, true)
	out := b.String()
	if strings.ContainsRune(out, 0x202e) || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("raw bidi or ESC in %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	// cli#109: standalone, the findings block starts with its first line; a blank line only
	// separates its sections, never leads, doubles or trails.
	if lines[0] == "" || strings.Contains(out, "\n\n\n") || strings.HasSuffix(out, "\n\n") {
		t.Errorf("a leading, doubled or trailing blank line: %q", out)
	}
	allowed := []string{"CRITICAL: ", "HIGH: ", "MEDIUM: ", "LOW: ", "INFO: ", "  MCP02.roles.", "    fix: ", "    and ", "findings: "}
	for _, line := range lines {
		if line == "" {
			continue // a section break
		}
		// A severity heading, a rule line, a fix or cut line, a location line (it names the
		// lockfile), or the summary; the suppress hint never prints under --all.
		loc := strings.HasPrefix(line, "    ") && strings.Contains(line, "  fastassert.lock")
		if loc && (strings.HasPrefix(line, "    fix: ") || strings.HasPrefix(line, "    and ")) {
			t.Errorf("a location line poses as a fix or cut line: %q", line)
		}
		if !loc && !slices.ContainsFunc(allowed, func(p string) bool { return strings.HasPrefix(line, p) }) {
			t.Errorf("a name broke a line: %q", line)
		}
	}
	if strings.Contains(out, "--all prints") {
		t.Errorf("suppress hint under --all: %q", out)
	}
}

// TestDestructiveHintAsReceived (Review focus 2): only a literal JSON true is a hint.
func TestDestructiveHintAsReceived(t *testing.T) {
	for _, c := range []struct {
		name string
		ann  any
		want []string
	}{
		{"string true", hint("true"), nil},
		{"number 1", hint(float64(1)), nil},
		{"null", hint(nil), nil},
		{"false", hint(false), nil},
		{"no hint", map[string]any{"readOnlyHint": false}, nil},
		{"no annotations", absent, nil},
		{"annotations not an object", []any{map[string]any{"destructiveHint": true}}, nil},
		{"annotations a string", "destructiveHint", nil},
		{"true", hint(true), []string{"destructive-visible-low high viewer/report [destructive-hint]"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			want(t, check(t, rules.Input{Run: run(file("viewer", "default", tl("report", c.ann)), file("admin", "default")), Config: cfg("viewer", "admin")}), c.want...)
		})
	}
	t.Run("false with a destructive name", func(t *testing.T) {
		want(t, check(t, rules.Input{Run: run(file("viewer", "default", tl("delete_user", hint(false)))), Config: cfg("viewer", "admin")}),
			"destructive-visible-low medium viewer/delete_user [destructive-name]")
	})
}

// TestNameTokens: a destructive name is one whose name tokens include a listed word, exactly.
func TestNameTokens(t *testing.T) {
	for name, fires := range map[string]bool{
		"deleteUser": true, "user_delete": true, "rm-file": true, "DROP.table": true, "reset_password": true,
		"purgeCache": true, "Shutdown": true,
		"deleted_items": false, "model": false, "removal": false, "rmdir": false, "kill" + string(rune(0x200b)): false,
	} {
		fs := check(t, rules.Input{Run: run(file("viewer", "default", tl(name, absent))), Config: cfg("viewer", "admin")})
		if (len(fs) == 1) != fires {
			t.Errorf("%q: %d findings, want fires=%v", name, len(fs), fires)
		}
	}
}

// TestOrderSource (Review focus 4, C6): the order comes from the config, else the base lockfile;
// HEAD's lockfile only outside CI. A PR reordering HEAD's lockfile cannot move a tool up.
func TestOrderSource(t *testing.T) {
	both := func() *surface.Set {
		return run(file("viewer", "default", tl("delete_x", absent)), file("admin", "default", tl("delete_x", absent)))
	}
	headRev := lockOf(t, []string{"admin", "viewer"}, both().Files...)
	base := lockOf(t, []string{"viewer", "admin"}, both().Files...)
	viewerLow := "destructive-visible-low medium viewer/delete_x [destructive-name]"
	for _, c := range []struct {
		name    string
		in      rules.Input
		want    []string
		noOrder bool
	}{
		{"config wins over HEAD", rules.Input{Run: both(), Lock: headRev, Config: cfg("viewer", "admin")}, []string{viewerLow}, false},
		{"config wins in CI", rules.Input{Run: both(), Lock: headRev, Base: headRev.Names(), Config: cfg("viewer", "admin"), CI: true}, []string{viewerLow}, false},
		{"base lockfile, no config", rules.Input{Run: both(), Lock: headRev, Base: base.Names(), CI: true}, []string{viewerLow}, false},
		{"HEAD lockfile locally", rules.Input{Run: both(), Lock: headRev},
			[]string{"destructive-visible-low medium admin/delete_x [destructive-name]"}, false},
		{"no order, two roles", rules.Input{Run: both()}, nil, true},
		{"CI: HEAD lockfile is not trusted", rules.Input{Run: both(), Lock: headRev, CI: true}, nil, true},
		{"CI: one role needs no order", rules.Input{Run: run(file("viewer", "default", tl("delete_x", absent))), Lock: headRev, CI: true}, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			want(t, check(t, c.in), c.want...)
			if NoOrder(c.in) != c.noOrder {
				t.Errorf("NoOrder = %v, want %v", !c.noOrder, c.noOrder)
			}
		})
	}
}

func TestSingleRole(t *testing.T) {
	in := rules.Input{Run: run(file("default", "default", tl("delete_all", hint(true))))}
	want(t, check(t, in))
	in.Config = cfg("default")
	want(t, check(t, in))
}

// TestUnlistedRole: a run role the order does not list is below the top.
func TestUnlistedRole(t *testing.T) {
	in := rules.Input{Run: run(file("guest", "default", tl("delete", absent)), file("admin", "default", tl("delete", absent))), Config: cfg("viewer", "admin")}
	want(t, check(t, in), "destructive-visible-low medium guest/delete [destructive-name]")
}

func gainedFixture(t *testing.T) (*lock.Lock, *surface.Set) {
	l := lockOf(t, []string{"viewer", "admin"},
		file("viewer", "default", tl("a", absent)),
		file("admin", "default", tl("a", absent), tl("purge", absent), tl("grant", absent)))
	r := run(
		file("viewer", "default", tl("a", absent), tl("report", absent), tl("grant", absent)),
		file("viewer", "extra", tl("x", absent)),
		file("admin", "default", tl("a", absent), tl("purge", absent), tl("grant", absent), tl("newadmin", absent)),
		file("guest", "default", tl("y", absent)))
	return l, r
}

// TestGainedVisibility (local, against HEAD's lockfile through in.Changes).
func TestGainedVisibility(t *testing.T) {
	l, r := gainedFixture(t)
	changes := lock.Diff(l, r, lock.DiffOptions{})
	fs := check(t, rules.Input{Run: r, Lock: l, Changes: changes, Config: cfg("viewer", "admin")})
	want(t, fs,
		"gained-visibility medium viewer/report [new-tool]",
		"gained-visibility high viewer/grant [from-higher-role]")
	for _, f := range fs {
		var line int
		for _, c := range changes {
			if c.Kind == "tool-added" && c.Role == "viewer" && c.Key == f.Tool {
				line = c.LockLine
			}
		}
		if line == 0 || f.Location.Line != line || f.Location.File != "fastassert.lock" {
			t.Errorf("%s: line %d, want the change's %d", f.Location.Pointer, f.Location.Line, line)
		}
	}
}

// TestGainedVisibilityBase (C3, spec G1): in CI the base lockfile supplies what changed, so the
// rule still fires after lock --update is committed (HEAD's lockfile equals the run). A (role,
// view) the base lacks is an empty set: viewer@extra and the unlisted guest gain every tool.
func TestGainedVisibilityBase(t *testing.T) {
	newPairs := []string{"gained-visibility medium viewer@extra/x [new-tool]", "gained-visibility medium guest/y [new-tool]"}
	base, r := gainedFixture(t)
	head := lockOf(t, []string{"viewer", "admin", "guest"}, r.Files...)
	in := rules.Input{Run: r, Lock: head, Base: base.Names(), Changes: lock.Diff(head, r, lock.DiffOptions{}), Config: cfg("viewer", "admin"), CI: true}
	if len(in.Changes) != 0 {
		t.Fatalf("HEAD's lockfile should equal the run: %+v", in.Changes)
	}
	fs := check(t, in)
	want(t, fs, append([]string{
		"gained-visibility medium viewer/report [new-tool]",
		"gained-visibility high viewer/grant [from-higher-role]"}, newPairs...)...)
	for _, f := range fs {
		role, view := "viewer", "default"
		switch f.Tool {
		case "x":
			view = "extra"
		case "y":
			role = "guest"
		}
		if n := head.EntryLine("tools", role, view, f.Tool); n == 0 || f.Location.Line != n {
			t.Errorf("%s: line %d, want %d", f.Location.Pointer, f.Location.Line, n)
		}
	}
	// A base that already shows viewer both tools: nothing gained.
	in.Base = lockOf(t, []string{"viewer", "admin"}, file("viewer", "default", tl("a", absent), tl("report", absent), tl("grant", absent)), file("admin", "default", tl("a", absent))).Names()
	want(t, check(t, in), newPairs...)
	// from-higher-role reads any view of a strictly higher role, never an equal or lower one.
	in.Base = lockOf(t, []string{"viewer", "mid", "admin"},
		file("viewer", "default", tl("a", absent)), file("mid", "default", tl("report", absent)), file("admin", "ops", tl("grant", absent))).Names()
	in.Config = cfg("viewer", "mid", "admin")
	want(t, check(t, in), append([]string{
		"gained-visibility high viewer/report [from-higher-role]",
		"gained-visibility high viewer/grant [from-higher-role]",
		"role-removed high mid []"}, newPairs...)...) // HEAD's lockfile lacks the base's mid
	// The same role in another view is not a higher role.
	in.Base = lockOf(t, []string{"viewer", "admin"},
		file("viewer", "default", tl("a", absent), tl("grant", absent)), file("viewer", "ops", tl("report", absent)), file("admin", "default")).Names()
	in.Config = cfg("viewer", "admin")
	want(t, check(t, in), append([]string{"gained-visibility medium viewer/report [new-tool]"}, newPairs...)...)
}

// TestGainedVisibilityBaseNewViewOrRole (fix round 1): with the lockfile committed, moving a
// higher role's tool into a new view of a lower role, or into a new (unlisted, so lower) role, is
// an escalation the base shows.
func TestGainedVisibilityBaseNewViewOrRole(t *testing.T) {
	base := lockOf(t, []string{"viewer", "admin"}, file("viewer", "default", tl("a", absent)), file("admin", "default", tl("grant", absent)))
	for _, c := range []struct {
		name  string
		roles []string
		extra *surface.File
		want  string
	}{
		{"new view", []string{"viewer", "admin"}, file("viewer", "extra", tl("grant", absent)), "gained-visibility high viewer@extra/grant [from-higher-role]"},
		{"new role", []string{"guest", "viewer", "admin"}, file("guest", "default", tl("grant", absent)), "gained-visibility high guest/grant [from-higher-role]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := run(file("viewer", "default", tl("a", absent)), c.extra, file("admin", "default", tl("grant", absent)))
			head := lockOf(t, c.roles, r.Files...)
			// The order is the base's (no base config): guest is unlisted, so below the top.
			want(t, check(t, rules.Input{Run: r, Lock: head, Base: base.Names(), CI: true}), c.want)
		})
	}
}

// TestPrecedence (C4): one finding per tool pointer; the higher severity wins, destructive-visible-low
// on a tie.
func TestPrecedence(t *testing.T) {
	l := lockOf(t, []string{"viewer", "admin"},
		file("viewer", "default", tl("a", absent)),
		file("admin", "default", tl("purge", absent), tl("reset_password", absent)))
	r := run(file("viewer", "default", tl("a", absent), tl("purge", hint(true)), tl("reset_password", absent)),
		file("admin", "default", tl("purge", absent), tl("reset_password", absent)))
	fs := check(t, rules.Input{Run: r, Lock: l, Changes: lock.Diff(l, r, lock.DiffOptions{}), Config: cfg("viewer", "admin")})
	want(t, fs,
		"destructive-visible-low high viewer/purge [destructive-hint]",
		"gained-visibility high viewer/reset_password [from-higher-role]")
}

func TestScopeAndViews(t *testing.T) {
	r := run(file("viewer", "default", tl("delete_x", absent)), file("viewer", "extra", tl("delete_x", absent)), file("admin", "default", tl("delete_x", absent)))
	want(t, check(t, rules.Input{Run: r, Config: cfg("viewer", "admin"), Scope: []string{"admin"}}))
	want(t, check(t, rules.Input{Run: r, Config: cfg("viewer", "admin"), Scope: []string{"viewer"}}),
		"destructive-visible-low medium viewer/delete_x [destructive-name]",
		"destructive-visible-low medium viewer@extra/delete_x [destructive-name]")
}

func TestMissingRule(t *testing.T) {
	for _, id := range []string{DestructiveVisibleLow, GainedVisibility, RoleRemoved} {
		p := pack(t)
		delete(p, id)
		if _, err := Check(rules.Input{}, p); err == nil || !strings.Contains(err.Error(), id) {
			t.Errorf("without %s: err %v", id, err)
		}
	}
}

// TestFindingShape: engine, file, OWASP and Tool as audit and ignoreTools need them.
func TestFindingShape(t *testing.T) {
	l := lockOf(t, []string{"viewer", "admin"}, file("viewer", "default", tl("drop_table", absent)), file("admin", "default"))
	fs := check(t, rules.Input{Run: run(file("viewer", "default", tl("drop_table", absent))), Lock: l, Config: cfg("viewer", "admin")})
	if len(fs) != 1 {
		t.Fatalf("findings %+v", fs)
	}
	f := fs[0]
	if f.Engine != "fastassert" || f.OWASP != "MCP02:2025" || f.Tool != "drop_table" || f.Location.File != "fastassert.lock" ||
		f.Location.Line != l.EntryLine("tools", "viewer", "default", "drop_table") || f.Location.Line == 0 {
		t.Fatalf("finding %+v", f)
	}
}

// TestRoleRemoved: a role of the base lockfile that HEAD's lockfile lacks, at the roles key,
// with no Tool (ignoreTools cannot lower it). A role missing only from the run is the gate's.
func TestRoleRemoved(t *testing.T) {
	two := lockOf(t, []string{"viewer", "admin"}, file("viewer", "default", tl("a", absent)), file("admin", "default", tl("b", absent)))
	one := lockOf(t, []string{"viewer"}, file("viewer", "default", tl("a", absent)))
	viewerRun := run(file("viewer", "default", tl("a", absent)))
	for _, c := range []struct {
		name string
		in   rules.Input
		want []string
	}{
		{"removed", rules.Input{Run: viewerRun, Lock: one, Base: two.Names(), CI: true}, []string{"role-removed high admin []"}},
		{"out of scope", rules.Input{Run: viewerRun, Lock: one, Base: two.Names(), CI: true, Scope: []string{"viewer"}}, nil},
		{"no base", rules.Input{Run: viewerRun, Lock: one}, nil},
		{"no head lockfile", rules.Input{Run: viewerRun, Base: two.Names(), CI: true}, nil},
		{"missing from the run only", rules.Input{Run: viewerRun, Lock: two, Base: two.Names(), CI: true}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := check(t, c.in)
			want(t, fs, c.want...)
			for _, f := range fs {
				if f.Tool != "" || f.Location.Line != one.RolesLine() || f.Location.Line == 0 {
					t.Errorf("finding %+v, want line %d and no tool", f, one.RolesLine())
				}
			}
		})
	}
}

// TestRoleRemovedMatchesGate: the finding pointers are lock.RemovedRoles, which audit's gate
// reason lines also use.
func TestRoleRemovedMatchesGate(t *testing.T) {
	mk := func(roles ...string) *lock.Lock { return &lock.Lock{Method: surface.MethodTest, Roles: roles} }
	base, head := mk("a", "b", "c", "d"), mk("b", "x")
	var ptrs []string
	for _, f := range check(t, rules.Input{Lock: head, Base: base.Names(), CI: true}) {
		ptrs = append(ptrs, f.Location.Pointer)
	}
	if w := lock.RemovedRoles(base.Names(), head, nil); !slices.Equal(ptrs, w) || len(w) != 3 {
		t.Fatalf("pointers %q, RemovedRoles %q", ptrs, w)
	}
}

// TestOverrideBeforeResolve (cli#117): off or a cap on destructive-visible-low applies before
// the family keeps one finding per tool, so the gained-visibility finding on the same tool stays.
func TestOverrideBeforeResolve(t *testing.T) {
	l := lockOf(t, []string{"viewer", "admin"},
		file("viewer", "default", tl("a", absent)),
		file("admin", "default", tl("a", absent), tl("grant", hint(true))))
	r := run(
		file("viewer", "default", tl("a", absent), tl("grant", hint(true))),
		file("admin", "default", tl("a", absent), tl("grant", hint(true))))
	changes := lock.Diff(l, r, lock.DiffOptions{})
	in := func(ovs ...config.Override) rules.Input {
		c := cfg("viewer", "admin")
		c.Overrides = ovs
		return rules.Input{Run: r, Lock: l, Changes: changes, Config: c}
	}
	base := got(check(t, in()))
	if len(base) != 1 || !strings.HasPrefix(base[0], "destructive-visible-low high viewer/grant ") {
		t.Fatalf("baseline = %q, want destructive-visible-low to win the tie", base)
	}
	for _, s := range []string{"off", "medium"} {
		want(t, check(t, in(config.Override{Rule: DestructiveVisibleLow, Severity: s, Reason: "r"})),
			"gained-visibility high viewer/grant [from-higher-role]")
	}
}
