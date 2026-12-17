package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/lock"
)

// wsChg is a tool-changed in role whose description differs from the lockfile's only in
// indentation (cli#126), or, with real, in its text.
func wsChg(role, key string, real bool) lock.Change {
	entry := func(d string) map[string]any { return map[string]any{"name": key, "description": d} }
	cur := "Get it.\n\nArgs:\n    x: y"
	if real {
		cur = "Get it now.\n\nArgs:\n    x: y"
	}
	return lock.Change{Kind: "tool-changed", Role: role, View: "default", Key: key, Fields: []string{"description"},
		Old: entry("Get it.\n\n    Args:\n        x: y"), New: entry(cur)}
}

func TestWriteChangesWhitespaceOnly(t *testing.T) {
	cs := []lock.Change{wsChg("viewer", "a", false), wsChg("viewer", "b", false), wsChg("viewer", "c", true), wsChg("viewer", "d", false)}
	want := "changes: 4 fail the gate (3 whitespace only)\n" +
		"  viewer: 4 changed\n" +
		"    changed c: description\n" +
		"    changed a: description (whitespace only)\n" +
		"    changed b: description (whitespace only)\n" +
		"    changed d: description (whitespace only)\n"
	if got := changesOut(cs, allNamed(4, ""), true, false); got != want {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

// The issue's shape: 71 changes in one role, 70 whitespace only, the real one sorting 51st. Its
// line is shown without --all, first (cli#126).
func TestWriteChangesWhitespaceOnlyCap(t *testing.T) {
	var cs []lock.Change
	for i := range 71 {
		cs = append(cs, wsChg("viewer", fmt.Sprintf("tool_%02d", i), i == 50))
	}
	got := changesOut(cs, allNamed(71, ""), true, false)
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if lines[0] != "changes: 71 fail the gate (70 whitespace only)" || lines[1] != "  viewer: 71 changed" {
		t.Fatalf("head: %q", got)
	}
	if lines[2] != "    changed tool_50: description" {
		t.Fatalf("the real change is not first: %q", got)
	}
	if n := strings.Count(got, "    changed tool_"); n != 20 {
		t.Fatalf("%d change lines, want 20: %q", n, got)
	}
	if lines[len(lines)-1] != "  and 51 more changes; --all lists them" {
		t.Fatalf("tail: %q", got)
	}
	all := changesOut(cs, allNamed(71, ""), true, true)
	if strings.Count(all, "(whitespace only)") != 70 || strings.Contains(all, "more changes") {
		t.Fatalf("--all: %q", all)
	}
}

// The cap is allotted to real changes first across the whole block: a real change in a later
// role, a tool-added and a bare change all print although an earlier role has 25 whitespace-only
// lines; scopes and buckets keep their B19 order.
func TestWriteChangesWhitespaceOnlyAllotment(t *testing.T) {
	var cs []lock.Change
	for i := range 25 {
		cs = append(cs, wsChg("viewer", fmt.Sprintf("w%02d", i), false))
	}
	cs = append(cs, wsChg("admin", "real", true), lock.Change{Kind: "tool-added", Role: "viewer", View: "default", Key: "new_tool"},
		lock.Change{Kind: "server-changed"})
	got := changesOut(cs, allNamed(len(cs), ""), true, false)
	for _, s := range []string{"  server changed\n", "    added new_tool\n", "  admin: 1 changed\n    changed real: description\n"} {
		if !strings.Contains(got, s) {
			t.Fatalf("missing %q: %q", s, got)
		}
	}
	if strings.Count(got, "(whitespace only)") != 17 || !strings.HasSuffix(got, "  and 8 more changes; --all lists them\n") {
		t.Fatalf("tagged lines or tail: %q", got)
	}
	if strings.Index(got, "  server changed") > strings.Index(got, "  viewer:") ||
		strings.Index(got, "  viewer:") > strings.Index(got, "  admin:") ||
		strings.Index(got, "(whitespace only)") > strings.Index(got, "    added new_tool") {
		t.Fatalf("B19 order broken: %q", got)
	}
	if !strings.HasPrefix(got, "changes: 28 fail the gate (25 whitespace only)\n") {
		t.Fatalf("heading: %q", got)
	}
}

// A scope whose changes are all whitespace only and all displaced by the cap prints no header:
// its lines count in the tail only (cli#126).
func TestWriteChangesWhitespaceOnlyScopeDisplaced(t *testing.T) {
	var cs []lock.Change
	for i := range 5 {
		cs = append(cs, wsChg("viewer", fmt.Sprintf("w%d", i), false))
	}
	for i := range 20 {
		cs = append(cs, wsChg("admin", fmt.Sprintf("r%02d", i), true))
	}
	got := changesOut(cs, allNamed(len(cs), ""), true, false)
	if strings.Contains(got, "viewer") || strings.Contains(got, "(whitespace only)") ||
		!strings.Contains(got, "  admin: 20 changed\n") || strings.Count(got, "    changed r") != 20 ||
		!strings.HasSuffix(got, "  and 5 more changes; --all lists them\n") {
		t.Fatalf("%q", got)
	}
}

// A tool named like the tag is quoted and not counted; a change named with a class (not
// failing) is never tagged or counted; a non-failing block never gets the heading count.
func TestWriteChangesWhitespaceOnlyNotTagged(t *testing.T) {
	cs := []lock.Change{wsChg("viewer", "description (whitespace only)", true)}
	got := changesOut(cs, allNamed(1, ""), true, false)
	if got != "changes: 1 fail the gate\n  viewer: 1 changed\n    changed \"description (whitespace only)\": description\n" {
		t.Fatalf("%q", got)
	}
	cs = []lock.Change{wsChg("viewer", "a", false)}
	got = changesOut(cs, []lock.NamedChange{{Index: 0, Class: "cosmetic"}}, false, false)
	if strings.Contains(got, "whitespace only") {
		t.Fatalf("non-failing block tagged: %q", got)
	}
	got = changesOut(cs, nil, true, false)
	if got != "" {
		t.Fatalf("no named change printed %q", got)
	}
}

func TestDocWhitespaceOnly(t *testing.T) {
	_, m := render(t, docCases()["whitespace-only"])
	for i, want := range []any{true, nil, nil} {
		if got := field(t, m, "surface", "changes", i).(map[string]any)["whitespaceOnly"]; got != want {
			t.Errorf("change %d whitespaceOnly = %v, want %v", i, got, want)
		}
	}
	// Without a whitespace-only change the key never appears, so older documents are unchanged.
	out, _ := render(t, docCases()["cosmetic-beside-added"])
	if strings.Contains(string(out), "whitespaceOnly") {
		t.Errorf("key present: %s", out)
	}
}

// The result message of a whitespace-only change says so; the rule entry and the fingerprints
// do not change, even when that change is the first tool-changed (cli#126).
func TestSARIFWhitespaceOnly(t *testing.T) {
	in := docCases()["whitespace-only"]
	_, l := renderSARIF(t, in)
	var msgs []string
	for _, r := range l.Runs[0].Results {
		if r.RuleID == "SURFACE.tool-changed" {
			msgs = append(msgs, r.Message.Text)
		}
	}
	want := []string{"surface change: tool-changed (whitespace only)", "surface change: tool-changed", "surface change: tool-changed"}
	if fmt.Sprint(msgs) != fmt.Sprint(want) {
		t.Errorf("messages %q, want %q", msgs, want)
	}
	for _, r := range l.Runs[0].Tool.Driver.Rules {
		if r.ID == "SURFACE.tool-changed" && r.ShortDescription.Text != "surface change: tool-changed" {
			t.Errorf("rule shortDescription = %q", r.ShortDescription.Text)
		}
	}
	plain := in
	plain.Changes = nil
	for _, c := range in.Changes {
		c.Old, c.New = nil, nil
		plain.Changes = append(plain.Changes, c)
	}
	_, p := renderSARIF(t, plain)
	for i, r := range l.Runs[0].Results {
		if r.PartialFingerprints["primaryLocationLineHash"] != p.Runs[0].Results[i].PartialFingerprints["primaryLocationLineHash"] {
			t.Errorf("result %d fingerprint moved", i)
		}
	}
}
