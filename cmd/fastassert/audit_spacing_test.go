package main

import (
	"slices"
	"strings"
	"testing"
)

// cli#109 Task 4: one blank line between sections of the audit text output (B19, D5).

// blankRule fails when out has a leading, doubled or trailing blank line, or when line 1 (a
// verdict) is not followed directly by line 2 (the lockfile status).
func blankRule(t *testing.T, name, out string) {
	t.Helper()
	if strings.HasPrefix(out, "\n") || strings.Contains(out, "\n\n\n") || strings.HasSuffix(out, "\n\n") {
		t.Errorf("%s: a leading, doubled or trailing blank line:\n%s", name, out)
	}
	lines := strings.Split(out, "\n")
	for _, v := range []string{"PASS: ", "FAIL: ", "ERROR: "} {
		if strings.HasPrefix(out, v) && (len(lines) < 2 || !strings.HasPrefix(lines[1], "fastassert.lock: ")) {
			t.Errorf("%s: line 2 is not the status line:\n%s", name, out)
		}
	}
}

// heads is the first line of each blank-separated section of out, cut to its first n bytes
// where n is the length of the matching want entry (so a want entry is a prefix).
func heads(out string, want []string) []string {
	var got []string
	for i, sec := range strings.Split(strings.TrimSuffix(out, "\n"), "\n\n") {
		h, _, _ := strings.Cut(sec, "\n")
		if i < len(want) && strings.HasPrefix(h, want[i]) {
			h = want[i]
		}
		got = append(got, h)
	}
	return got
}

func checkHeads(t *testing.T, name, out string, want ...string) {
	t.Helper()
	blankRule(t, name, out)
	if got := heads(out, want); !slices.Equal(got, want) {
		t.Errorf("%s: sections\n got %q\nwant %q\n%s", name, got, want, out)
	}
}

// fullGateCase is a full CI gate: a config loosening (discovery), a config change for
// information (failOn lowered), a failing change (tool added), HIGH path-unbounded, MEDIUM
// progressive-discovery and an info fold (a refresh-needed from a cosmetic change). Its
// sections: verdict, GATE line, failing changes, config info, HIGH, MEDIUM and the info fold;
// it has no non-failing changes section.
func fullGateCase(t *testing.T, args ...string) ciCase {
	cosmeticBase := map[string]any{"name": "c", "inputSchema": map[string]any{"type": "object"}}
	cosmeticHead := map[string]any{"name": "c", "inputSchema": map[string]any{"type": []any{"object"}}}
	base := sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"}), tool("search_tools", ""), cosmeticBase}}
	head := sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"}), tool("search_tools", ""), cosmeticHead, tool("a", "")}}
	lk := lockOf(t, "", base)
	return ciCase{
		base: map[string]gitEntry{"fastassert.lock": lk, "fastassert.yaml": yamlOf("schemaVersion: 1\nci:\n  failOn: high\n")},
		head: map[string]gitEntry{"fastassert.lock": lk, "fastassert.yaml": yamlOf("schemaVersion: 1\ndiscovery: all-enabled\nci:\n  failOn: medium\n")},
		run:  []sf{head}, args: append([]string{"--ci", "--base", "BASE"}, args...),
	}
}

func TestAuditSpacingSections(t *testing.T) {
	closed := sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": "object", "additionalProperties": false}}}}
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	cosmetic := sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": []any{"object"}}}}}
	lockA := lockOf(t, "", viewerA)
	failOn := func(level, extra string) gitEntry {
		return yamlOf("schemaVersion: 1\n" + extra + "ci:\n  failOn: " + level + "\n")
	}
	gate := []string{"--ci", "--base", "BASE"}

	t.Run("PASS with no findings", func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, closed)
		newRun(t, dir, closed)
		_, out, _ := auditIn(t, dir, noEnv)
		checkHeads(t, "no findings", out, "PASS: ")
	})
	t.Run("GATE with no failing change", func(t *testing.T) {
		_, out, _ := runCICase(t, ciCase{
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("high", "")},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("critical", "")},
			run:  []sf{cosmetic}, args: gate})
		checkHeads(t, "GATE only", out, "PASS: ", "GATE.config-loosened high: ", "info: ", "changes not failing: ")
	})
	t.Run("config info only", func(t *testing.T) {
		_, out, _ := runCICase(t, ciCase{
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("high", "approvers: [alice]\n")},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("medium", "approvers: [alice]\n")},
			run:  []sf{cosmetic}, args: gate})
		checkHeads(t, "config info", out, "PASS: ", "config info: ", "info: ", "changes not failing: ")
	})
	t.Run("rules not run", func(t *testing.T) {
		_, out, _ := runCICase(t, ciCase{run: []sf{viewerA}, args: []string{"--ci", "--role", "viewer"}, reader: "fake"})
		checkHeads(t, "rules not run", out, "FAIL: ", "  ", "changes: ", msgRulesNotRun)
	})
	t.Run("all findings folded", func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, viewerA)
		newRun(t, dir, viewerA)
		_, out, _ := auditIn(t, dir, noEnv)
		checkHeads(t, "folded", out, "PASS: ", "info: ")
	})
	t.Run("write-first", func(t *testing.T) {
		dir := t.TempDir()
		newRun(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}})
		_, out, _ := auditIn(t, dir, noEnv)
		checkHeads(t, "write-first", out, "FAIL: ", "role-added 1", "HIGH: ", "--all prints the location to suppress")
	})
	t.Run("--surface-only helper", func(t *testing.T) {
		dir := t.TempDir()
		changedFixture(t, dir)
		_, out, _ := auditIn(t, dir, noEnv, "--surface-only")
		checkHeads(t, "helper", out, "fastassert.lock: ", "changes: ")
	})
	t.Run("full gate shape, text and json stderr", func(t *testing.T) {
		code, out, _ := runCICase(t, fullGateCase(t))
		if code != 1 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		checkHeads(t, "full gate", out, "FAIL: ", "GATE.config-loosened high: ", "changes: ", "config info: ",
			"HIGH: ", "MEDIUM: ", "info: ")
		for _, f := range docFormats {
			code, _, stderr := runCICase(t, fullGateCase(t, "-f", f))
			if code != 1 || stderr != withoutFindings(t, out) {
				t.Errorf("%s: exit %d stderr\n%s\nwant\n%s", f, code, stderr, withoutFindings(t, out))
			}
			checkHeads(t, f+" stderr", stderr, "FAIL: ", "GATE.config-loosened high: ", "changes: ", "config info: ")
		}
	})
}

// TestWithoutFindings: the test helper drops every findings section, from the first severity or
// fold section through the summary line, and nothing else.
func TestWithoutFindings(t *testing.T) {
	in := "FAIL: x\nfastassert.lock: changed\n\nchanges: 1 fail the gate\n  a\n\nHIGH: 1\n  R: m\n\nMEDIUM: 1\n  S: n\n\n" +
		"info: 1 hidden\nfindings: 3\n\nchanges not failing: 1\n  b\n"
	want := "FAIL: x\nfastassert.lock: changed\n\nchanges: 1 fail the gate\n  a\n\nchanges not failing: 1\n  b\n"
	if got := withoutFindings(t, in); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := withoutFindings(t, "PASS: x\nfastassert.lock: match\n"); got != "PASS: x\nfastassert.lock: match\n" {
		t.Errorf("no findings: %q", got)
	}
}
