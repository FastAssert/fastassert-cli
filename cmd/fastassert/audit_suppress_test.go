package main

import (
	"strings"
	"testing"
	"time"
)

// cli#84 renamed a detail code. Suppressions key on rule + location, never on the detail, so a
// suppressed destructive-hint finding stays suppressed. (cli#99: the field is query, since a
// note field such as reason is now INFO note-field.)
func TestSuppressionSurvivesDetailRename(t *testing.T) {
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }
	dir := t.TempDir()
	del := map[string]any{"name": "delete_item", "annotations": map[string]any{"destructiveHint": true},
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"query": map[string]any{"type": "string"}}}}
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: medium\nsuppressions:\n  - rule: MCP02.schema.unconstrained-string\n"+
		"    location: viewer/delete_item#/inputSchema/properties/query\n    reason: r\n    expires: 2026-11-20\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{del}})
	newRun(t, dir, sf{role: "viewer", tools: []any{del}})
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 0 || !strings.Contains(stdout, "\nsuppressed: 1 (MCP02.schema.unconstrained-string 1); --all shows them\n") {
		t.Fatalf("exit %d stdout %q, want 0 and suppressed", code, stdout)
	}
	// --all lists it: the detail and the mark on its location line.
	code, stdout, _ = auditIn(t, dir, noEnv, "--all")
	if code != 0 || !locLine(stdout, "delete_item › query", "destructive-hint", "viewer/delete_item#/inputSchema/properties/query", true) {
		t.Fatalf("--all: exit %d stdout %q, want 0, destructive-hint and suppressed", code, stdout)
	}
}

// cli#99: a suppression written while reason was HIGH destructive-hint still holds now that the
// field is INFO note-field: the gate passes, and --all shows the finding as suppressed.
func TestSuppressionSurvivesNoteFieldDrop(t *testing.T) {
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }
	dir := t.TempDir()
	del := map[string]any{"name": "delete_item", "annotations": map[string]any{"destructiveHint": true},
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"reason": map[string]any{"type": "string"}}}}
	writeConfig(t, dir, "schemaVersion: 1\nsuppressions:\n  - rule: MCP02.schema.unconstrained-string\n"+
		"    location: viewer/delete_item#/inputSchema/properties/reason\n    reason: r\n    expires: 2026-11-20\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{del}})
	newRun(t, dir, sf{role: "viewer", tools: []any{del}})
	code, stdout, _ := auditIn(t, dir, noEnv, "--all")
	if code != 0 || !strings.Contains(stdout, "\nINFO: 1 suppressed\n  MCP02.schema.unconstrained-string: ") ||
		!locLine(stdout, "delete_item › reason", "note-field", "viewer/delete_item#/inputSchema/properties/reason", true) {
		t.Fatalf("exit %d stdout %q, want 0, info note-field and suppressed", code, stdout)
	}
}

// cli#84: the detail says why a tool counts as destructive, and the fix line fits an ID.
// cli#99: the finding is MEDIUM (so failOn: medium to fail) with its own fix line.
func TestDestructiveHintDetail(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: medium\n")
	del := map[string]any{"name": "delete_org", "annotations": map[string]any{"destructiveHint": true},
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"org_id": map[string]any{"type": "string"}}}}
	seedLock(t, dir, sf{role: "viewer", tools: []any{del}})
	newRun(t, dir, sf{role: "viewer", tools: []any{del}})
	code, stdout, _ := auditIn(t, dir, noEnv)
	const fix = "\n    fix: This tool is marked destructive and this value shapes what it does: constrain it with an enum, pattern or maxLength, or suppress it if the server only stores it\n"
	if code != 1 || !strings.Contains(stdout, "\nMEDIUM: 1 failing (failOn medium)\n  MCP02.schema.unconstrained-string: ") ||
		!locLine(stdout, "delete_org › org_id", "destructive-hint", "", false) || strings.Count(stdout, fix) != 1 {
		t.Fatalf("exit %d stdout %q", code, stdout)
	}
}
