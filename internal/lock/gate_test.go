package lock

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func toolChange(kind, key string, old, cur any, fields ...string) Change {
	return Change{Kind: kind, Role: "viewer", View: "default", Key: key, Old: old, New: cur, Fields: fields}
}

// The changes of the Gate table, shared by TestGateScenarios and the Named tests.
var (
	gateAdded    = toolChange("tool-added", "x", nil, nil)
	gateCosmetic = toolChange("tool-changed", "x",
		map[string]any{"name": "x", "inputSchema": map[string]any{"type": "string"}},
		map[string]any{"name": "x", "inputSchema": map[string]any{"type": []any{"string"}}}, "inputSchema")
	gateReal = toolChange("tool-changed", "x",
		map[string]any{"name": "x", "inputSchema": map[string]any{"type": "string"}},
		map[string]any{"name": "x", "inputSchema": map[string]any{"type": "number"}}, "inputSchema")
)

// gateCases is the Gate table: TestGateScenarios checks each row's verdict, and
// TestGateNamedAgreesWithReasons checks Named and Notes against its Reasons.
var gateCases = []struct {
	name       string
	in         GateInput
	exit       int
	status     string
	wantReason string
}{
	{"match", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true}, 0, StatusMatch, ""},
	{"added fails", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Changes: []Change{gateAdded}}, 1, StatusChanged, "tool-added"},
	{"unreadable local", GateInput{Lock: LockUnreadable}, 2, StatusUnreadable, ""},
	{"newer local", GateInput{Lock: LockNewer}, 2, StatusUnreadable, "upgrade fastassert"},
	{"newer CI", GateInput{CI: true, Lock: LockNewer, BaseHasLock: true}, 4, StatusUnreadable, "upgrade fastassert"},
	// cli#86: a newer base cannot be judged by this binary; a newer HEAD beats the scope refusal.
	{"newer base CI", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, BaseNewer: true}, 4, StatusUnreadable, "base fastassert.lock was written by a newer fastassert"},
	{"newer HEAD scoped CI", GateInput{CI: true, Lock: LockNewer, BaseHasLock: true, Scope: []string{"viewer"}}, 4, StatusUnreadable, "upgrade fastassert"},
	{"unreadable CI", GateInput{CI: true, Lock: LockUnreadable, BaseHasLock: true}, 4, StatusUnreadable, ""},
	{"unreadable CI with init and no base", GateInput{CI: true, Lock: LockUnreadable, Init: true}, 4, StatusUnreadable, ""},
	{"absent CI base", GateInput{CI: true, Lock: LockAbsent, BaseHasLock: true}, 4, StatusLockfileDeleted, ""},
	{"absent CI base and init", GateInput{CI: true, Lock: LockAbsent, BaseHasLock: true, Init: true}, 4, StatusLockfileDeleted, ""},
	{"absent CI no base, init", GateInput{CI: true, Lock: LockAbsent, Init: true, Changes: []Change{gateAdded}}, 0, StatusInit, ""},
	{"absent CI no base, no init", GateInput{CI: true, Lock: LockAbsent, Changes: []Change{gateAdded}}, 1, StatusChanged, "commit fastassert.lock, or pass --init"},
	{"absent CI no base, no init, no changes", GateInput{CI: true, Lock: LockAbsent}, 1, StatusChanged, "commit fastassert.lock, or pass --init"},
	{"absent local", GateInput{Lock: LockAbsent, Changes: []Change{gateAdded}}, 0, StatusWriteFirst, ""},
	{"scope outside base roles", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"ghost"}, BaseRoles: []string{"viewer", "admin"}}, 4, StatusScopedInCI, `"ghost"`},
	{"scope a strict subset of base roles", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"viewer"}, BaseRoles: []string{"viewer", "admin"}}, 4, StatusScopedInCI, `"admin"`},
	{"scope equals base roles", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"admin", "viewer"}, BaseRoles: []string{"viewer", "admin"}}, 0, StatusMatch, ""},
	{"scope equals base roles, a change", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"viewer"}, BaseRoles: []string{"viewer"}, Changes: []Change{gateAdded}}, 1, StatusChanged, "tool-added"},
	{"scope repeats a base role, misses another", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"viewer", "viewer"}, BaseRoles: []string{"viewer", "admin"}}, 4, StatusScopedInCI, `"admin"`},
	{"scope with no base lockfile", GateInput{CI: true, Lock: LockPresent, Scope: []string{"viewer"}}, 0, StatusMatch, `scoped to "viewer"`},
	{"scope with an unreadable base lockfile", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"viewer"}}, 4, StatusScopedInCI, "base fastassert.lock is unreadable"},
	{"scope with an unreadable base, lockfile absent", GateInput{CI: true, Lock: LockAbsent, BaseHasLock: true, Scope: []string{"viewer"}}, 4, StatusScopedInCI, "unreadable"},
	{"empty scope in CI with base", GateInput{CI: true, Lock: LockPresent, Scope: []string{}, BaseRoles: []string{"viewer"}}, 4, StatusScopedInCI, "empty scope"},
	{"empty scope in CI no base", GateInput{CI: true, Lock: LockPresent, Scope: []string{}}, 4, StatusScopedInCI, "empty scope"},
	{"empty scope local", GateInput{Lock: LockPresent, Scope: []string{}}, 0, StatusMatch, ""},
	{"missing role plus real change in another scoped role", GateInput{Lock: LockPresent, Scope: []string{"admin", "viewer"},
		Changes: []Change{{Kind: "role-added", Role: "admin"}, gateReal}}, 1, StatusChanged, "tool-changed"},
	{"missing role plus method change", GateInput{Lock: LockPresent, Scope: []string{"admin"},
		Changes: []Change{{Kind: "method-changed"}, {Kind: "role-added", Role: "admin"}}}, 1, StatusChanged, "method-changed"},
	{"missing role plus cosmetic elsewhere", GateInput{Lock: LockPresent, Scope: []string{"admin", "viewer"},
		Changes: []Change{{Kind: "role-added", Role: "admin"}, gateCosmetic}}, 0, StatusWriteFirst, "cosmetic"},
	{"scope rule beats unreadable", GateInput{CI: true, Lock: LockUnreadable, Scope: []string{"ghost"}, BaseRoles: []string{"viewer"}}, 4, StatusScopedInCI, ""},
	{"local scoped role missing", GateInput{Lock: LockPresent, Scope: []string{"admin"},
		Changes: []Change{{Kind: "role-added", Role: "admin"}, {Kind: "tool-added", Role: "admin", Key: "x"}}}, 0, StatusWriteFirst, `"admin"`},
	{"CI scoped role missing is a change", GateInput{CI: true, Lock: LockPresent, Scope: []string{"admin"},
		Changes: []Change{{Kind: "role-added", Role: "admin"}}}, 1, StatusChanged, "role-added"},
	{"local role-added outside scope", GateInput{Lock: LockPresent, Scope: []string{"viewer"},
		Changes: []Change{{Kind: "role-added", Role: "admin"}}}, 1, StatusChanged, ""},
	{"cosmetic only", GateInput{CI: true, Lock: LockPresent, Changes: []Change{gateCosmetic}}, 0, StatusRefreshNeeded, "cosmetic"},
	{"cosmetic with Fields lie", GateInput{CI: true, Lock: LockPresent, Changes: []Change{toolChange("tool-changed", "x", gateReal.Old, gateReal.New, "description")}}, 1, StatusChanged, ""},
	{"real change fails", GateInput{CI: true, Lock: LockPresent, Changes: []Change{gateReal}}, 1, StatusChanged, ""},
	{"G5 nil values with inputSchema field", GateInput{CI: true, Lock: LockPresent, Changes: []Change{toolChange("tool-changed", "x", nil, nil, "inputSchema")}}, 1, StatusChanged, ""},
	{"cosmetic plus real", GateInput{CI: true, Lock: LockPresent, Changes: []Change{gateCosmetic, gateReal}}, 1, StatusChanged, ""},
	{"volatile added", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"x"}, Changes: []Change{gateAdded}}, 0, StatusRefreshNeeded, "volatile"},
	{"volatile removed", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"x"}, Changes: []Change{toolChange("tool-removed", "x", nil, nil)}}, 0, StatusRefreshNeeded, "volatile"},
	{"volatile changed", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"x"}, Changes: []Change{gateReal}}, 1, StatusChanged, ""},
	{"other tool added, x volatile", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"x"}, Changes: []Change{toolChange("tool-added", "y", nil, nil)}}, 1, StatusChanged, ""},
	{"volatile name is not a prompt", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"x"}, Changes: []Change{{Kind: "prompt-added", Key: "x"}}}, 1, StatusChanged, ""},
	{"cosmetic and volatile", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"x"}, Changes: []Change{gateCosmetic, toolChange("tool-added", "x", nil, nil)}}, 0, StatusRefreshNeeded, "cosmetic"},
}

func TestGateScenarios(t *testing.T) {
	for _, tt := range gateCases {
		t.Run(tt.name, func(t *testing.T) {
			got := Gate(tt.in)
			if got.Exit != tt.exit || got.Status != tt.status {
				t.Fatalf("Gate = %d %s %q; want %d %s", got.Exit, got.Status, got.Reasons, tt.exit, tt.status)
			}
			if tt.wantReason != "" && !strings.Contains(strings.Join(got.Reasons, "\n"), tt.wantReason) {
				t.Fatalf("reasons %q lack %q", got.Reasons, tt.wantReason)
			}
		})
	}
}

// TestGateReasonsOmitEmptyParts: a change with no role, view or key names only its kind.
func TestGateReasonsOmitEmptyParts(t *testing.T) {
	got := Gate(GateInput{CI: true, Lock: LockPresent, Changes: []Change{
		{Kind: "method-changed"},
		{Kind: "role-added", Role: "admin"},
		{Kind: "tool-added", Role: "viewer", View: "default", Key: "x"},
	}})
	want := []string{"method-changed", `role-added role "admin"`, `tool-added role "viewer" view "default" key "x"`}
	if !slices.Equal(got.Reasons, want) {
		t.Fatalf("reasons = %q, want %q", got.Reasons, want)
	}
	got = Gate(GateInput{CI: true, Lock: LockPresent, Changes: []Change{{Kind: "tool-added", Key: ""}, {Kind: "tool-removed", Role: "r", Key: "k"}}})
	want = []string{"tool-added", `tool-removed role "r" key "k"`}
	if !slices.Equal(got.Reasons, want) {
		t.Fatalf("reasons = %q, want %q", got.Reasons, want)
	}
}

func TestGateReasonsCapped(t *testing.T) {
	var cs []Change
	for range 50 {
		cs = append(cs, toolChange("tool-added", "x\x1b[31m", nil, nil))
	}
	got := Gate(GateInput{CI: true, Lock: LockPresent, Changes: cs})
	if len(got.Reasons) != maxReasonChanges+1 || !strings.HasPrefix(got.Reasons[maxReasonChanges], "and 30 more") {
		t.Fatalf("reasons = %d: %q", len(got.Reasons), got.Reasons[len(got.Reasons)-1])
	}
	if slices.ContainsFunc(got.Reasons, func(s string) bool { return strings.Contains(s, "\x1b") }) {
		t.Fatalf("raw escape in reasons")
	}
}

// FailingChanges names the changes that make Gate exit 1, and nothing else (cli#72 D9, A8).
func TestFailingChanges(t *testing.T) {
	added := toolChange("tool-added", "x", nil, nil)
	cosmetic := toolChange("tool-changed", "x",
		map[string]any{"name": "x", "inputSchema": map[string]any{"type": "string"}},
		map[string]any{"name": "x", "inputSchema": map[string]any{"type": []any{"string"}}}, "inputSchema")
	real := toolChange("tool-changed", "y",
		map[string]any{"name": "y", "inputSchema": map[string]any{"type": "string"}},
		map[string]any{"name": "y", "inputSchema": map[string]any{"type": "number"}}, "inputSchema")
	volAdd, volRemove := toolChange("tool-added", "v", nil, nil), toolChange("tool-removed", "v", nil, nil)
	adminTool := Change{Kind: "tool-added", Role: "admin", View: "default", Key: "z"}
	tests := []struct {
		name string
		in   GateInput
		want []int
	}{
		{"cosmetic, volatile and a real change", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"v"},
			Changes: []Change{cosmetic, volAdd, real, volRemove}}, []int{2}},
		{"a volatile tool-changed still fails", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"y"},
			Changes: []Change{cosmetic, real}}, []int{1}},
		{"local scoped role the lockfile lacks is set aside", GateInput{Lock: LockPresent, Scope: []string{"admin", "viewer"},
			Changes: []Change{{Kind: "role-added", Role: "admin"}, adminTool, real}}, []int{2}},
		{"rule 2: every change fails, volatile too", GateInput{CI: true, Lock: LockAbsent, VolatileTools: []string{"v", "x"},
			Changes: []Change{cosmetic, added, volAdd}}, []int{0, 1, 2}},
		{"cosmetic only", GateInput{CI: true, Lock: LockPresent, Changes: []Change{cosmetic}}, nil},
		{"volatile only", GateInput{CI: true, Lock: LockPresent, VolatileTools: []string{"v"}, Changes: []Change{volAdd, volRemove}}, nil},
		{"exit 4 scoped-in-ci", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"ghost"},
			BaseRoles: []string{"viewer"}, Changes: []Change{real}}, nil},
		{"exit 2 unreadable", GateInput{Lock: LockUnreadable, Changes: []Change{real}}, nil},
		{"exit 4 lockfile deleted", GateInput{CI: true, Lock: LockAbsent, BaseHasLock: true, Changes: []Change{real}}, nil},
		{"local write-first", GateInput{Lock: LockAbsent, Changes: []Change{added}}, nil},
		{"CI init", GateInput{CI: true, Lock: LockAbsent, Init: true, Changes: []Change{added}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FailingChanges(tt.in); !slices.Equal(got, tt.want) {
				t.Errorf("FailingChanges = %v, want %v (Gate %+v)", got, tt.want, Gate(tt.in))
			}
		})
	}
}

// namedClasses are the classes of NamedChange, in the order Gate lists them in Reasons.
var namedClasses = []string{"", "cosmetic", "volatile"}

// checkNamed asserts the Named and Notes invariants of res against in (cli#102 Task 1): no
// Index out of range or repeated; per class, prefixed over the named changes is the change
// lines of Reasons, in order, cap line included; and Reasons without those lines is Notes.
func checkNamed(t *testing.T, in GateInput, res GateResult) {
	t.Helper()
	seen := map[int]bool{}
	for _, n := range res.Named {
		if n.Index < 0 || n.Index >= len(in.Changes) {
			t.Fatalf("Named index %d out of range [0,%d)", n.Index, len(in.Changes))
		}
		if seen[n.Index] {
			t.Fatalf("Named index %d repeated: %+v", n.Index, res.Named)
		}
		seen[n.Index] = true
		if !slices.Contains(namedClasses, n.Class) {
			t.Fatalf("Named class %q is not one of %q", n.Class, namedClasses)
		}
	}
	var lines []string
	for _, class := range namedClasses {
		var idx []int
		for _, n := range res.Named {
			if n.Class == class {
				idx = append(idx, n.Index)
			}
		}
		lines = append(lines, prefixed(class, pick(in.Changes, idx))...)
	}
	// The change lines are one run inside Reasons; what is left is the notes.
	rest := slices.Clone(res.Reasons)
	if len(lines) > 0 {
		at := -1
		for i := 0; i+len(lines) <= len(res.Reasons); i++ {
			if slices.Equal(res.Reasons[i:i+len(lines)], lines) {
				at = i
				break
			}
		}
		if at < 0 {
			t.Fatalf("change lines %q of Named are not a run of Reasons %q", lines, res.Reasons)
		}
		rest = slices.Delete(rest, at, at+len(lines))
	}
	if !slices.Equal(rest, res.Notes) {
		t.Fatalf("Notes = %q, want Reasons minus change lines %q (Reasons %q, Named %+v)", res.Notes, rest, res.Reasons, res.Named)
	}
	// Every change line Gate wrote is accounted for: Reasons holds no change line beyond Named.
	if len(res.Reasons) != len(res.Notes)+len(lines) {
		t.Fatalf("Reasons %q: %d notes + %d change lines", res.Reasons, len(res.Notes), len(lines))
	}
}

func TestGateNamedAgreesWithReasons(t *testing.T) {
	for _, tt := range gateCases {
		t.Run(tt.name, func(t *testing.T) {
			checkNamed(t, tt.in, Gate(tt.in))
		})
	}
	// The table has no row with a scope note before changes, nor with both kinds of note.
	extra := []GateInput{
		{CI: true, Lock: LockPresent, Scope: []string{"viewer"}, Changes: []Change{gateAdded}},
		{CI: true, Lock: LockPresent, Scope: []string{"viewer"}, Changes: []Change{gateCosmetic}},
		{CI: true, Lock: LockAbsent, Scope: []string{"viewer"}, Changes: []Change{gateAdded, gateCosmetic}},
		{Lock: LockPresent, Scope: []string{"admin", "viewer"}, VolatileTools: []string{"x"},
			Changes: []Change{{Kind: "role-added", Role: "admin"}, gateCosmetic, gateAdded}},
	}
	for i, in := range extra {
		res := Gate(in)
		if len(res.Named) == 0 {
			t.Fatalf("extra %d: no change named: %+v", i, res)
		}
		checkNamed(t, in, res)
	}
}

// TestGateNamedUncapped: Reasons is capped at 20 change lines plus "and N more"; Named is not.
func TestGateNamedUncapped(t *testing.T) {
	var cs []Change
	for i := range 50 {
		cs = append(cs, toolChange("tool-added", fmt.Sprintf("t%d\x1b[31m", i), nil, nil))
	}
	in := GateInput{CI: true, Lock: LockPresent, Changes: cs}
	got := Gate(in)
	if len(got.Named) != 50 {
		t.Fatalf("len(Named) = %d, want 50", len(got.Named))
	}
	for i, n := range got.Named {
		if n.Index != i || n.Class != "" {
			t.Fatalf("Named[%d] = %+v, want {%d \"\"}", i, n, i)
		}
	}
	if len(got.Reasons) != maxReasonChanges+1 || got.Reasons[maxReasonChanges] != "and 30 more" {
		t.Fatalf("Reasons = %d lines, last %q", len(got.Reasons), got.Reasons[len(got.Reasons)-1])
	}
	if len(got.Notes) != 0 {
		t.Fatalf("Notes = %q, want none", got.Notes)
	}
	checkNamed(t, in, got)
}

// TestGateNamedEmptyOnRefusal: a verdict that judges no change names none; its reasons are notes.
func TestGateNamedEmptyOnRefusal(t *testing.T) {
	cs := []Change{gateReal, gateAdded}
	tests := []struct {
		name   string
		in     GateInput
		status string
	}{
		{"newer", GateInput{CI: true, Lock: LockNewer, BaseHasLock: true, Changes: cs}, StatusUnreadable},
		{"scoped-in-ci", GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: []string{"ghost"}, BaseRoles: []string{"viewer"}, Changes: cs}, StatusScopedInCI},
		{"unreadable", GateInput{Lock: LockUnreadable, Changes: cs}, StatusUnreadable},
		{"lockfile-deleted", GateInput{CI: true, Lock: LockAbsent, BaseHasLock: true, Changes: cs}, StatusLockfileDeleted},
		{"init", GateInput{CI: true, Lock: LockAbsent, Init: true, Changes: cs}, StatusInit},
		{"local write-first", GateInput{Lock: LockAbsent, Changes: cs}, StatusWriteFirst},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Gate(tt.in)
			if got.Status != tt.status {
				t.Fatalf("status = %s, want %s", got.Status, tt.status)
			}
			if got.Named != nil {
				t.Fatalf("Named = %+v, want nil", got.Named)
			}
			if len(got.Reasons) == 0 || !slices.Equal(got.Notes, got.Reasons) {
				t.Fatalf("Notes = %q, want Reasons %q", got.Notes, got.Reasons)
			}
		})
	}
}

// TestGateNamedFailingHidesNonFailing: once a change fails, Gate names only the failing ones.
func TestGateNamedFailingHidesNonFailing(t *testing.T) {
	in := GateInput{CI: true, Lock: LockPresent, Changes: []Change{gateCosmetic, gateReal}}
	got := Gate(in)
	want := []NamedChange{{Index: 1, Class: ""}}
	if !slices.Equal(got.Named, want) {
		t.Fatalf("Named = %+v, want %+v", got.Named, want)
	}
	checkNamed(t, in, got)
}
