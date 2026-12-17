package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Roles family (cli#55) in audit: a role removed against the base prints once, as the finding;
// the gate still sets the exit code.

const (
	removedFinding = "\n  MCP02.roles.role-removed: A role in the base fastassert.lock is missing from this change's fastassert.lock\n    admin  fastassert.lock:4\n"
	removedReason  = "role \"admin\" is in the base fastassert.lock and was removed"
)

// roleRemovedCase: base lockfile with viewer and admin, HEAD's with viewer only.
func roleRemovedCase(t *testing.T, baseCfg string, args ...string) ciCase {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	base := map[string]gitEntry{"fastassert.lock": lockOf(t, twoRoles, viewerA, sf{role: "admin", tools: []any{tool("b", "")}})}
	if baseCfg != "" {
		base["fastassert.yaml"] = yamlOf(baseCfg)
	}
	return ciCase{base: base, head: map[string]gitEntry{"fastassert.lock": lockOf(t, "", viewerA)},
		run: []sf{viewerA}, args: append([]string{"--ci", "--base", "BASE"}, args...)}
}

func TestAuditRoleRemovedOnce(t *testing.T) {
	code, stdout, stderr := runCICase(t, roleRemovedCase(t, ""))
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" || !strings.Contains(stdout, removedFinding) ||
		strings.Contains(stdout, removedReason) || strings.Count(stdout, "admin") != 1 {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// TestAuditRoleRemovedFailOnCritical: failOn above high does not let a removal pass, because the
// gate, not the finding, sets the exit code.
func TestAuditRoleRemovedFailOnCritical(t *testing.T) {
	code, stdout, stderr := runCICase(t, roleRemovedCase(t, "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  failOn: critical\n"))
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" || !strings.Contains(stdout, removedFinding) || strings.Contains(stdout, removedReason) {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// TestAuditRoleRemovedSurfaceOnly: with no rules run, the gate's reason line is what reports it.
func TestAuditRoleRemovedSurfaceOnly(t *testing.T) {
	code, stdout, stderr := runCICase(t, roleRemovedCase(t, "", "--surface-only"))
	if code != 1 || !strings.Contains(stdout, "\n  "+removedReason+"\n") || strings.Contains(stdout, "MCP02.roles.") {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// TestAuditRoleRemovedSuppressionRefused: role-removed cannot be suppressed (a suppression could
// never change the exit the gate sets); the base config naming it is refused, exit 2.
func TestAuditRoleRemovedSuppressionRefused(t *testing.T) {
	cfg := "schemaVersion: 1\nroles: [viewer, admin]\nsuppressions:\n  - rule: MCP02.roles.role-removed\n    location: admin/x\n    reason: r\n    expires: 2026-12-01\n"
	code, stdout, stderr := runCICase(t, roleRemovedCase(t, cfg))
	if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot be suppressed") {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// TestAuditGainedVisibilityNewView (fix round 1): with the lockfile committed in the PR, a higher
// role's tool moved into a new view or a new role of a lower role fails CI with a HIGH finding.
func TestAuditGainedVisibilityNewView(t *testing.T) {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	adminG := sf{role: "admin", tools: []any{tool("grant", "")}}
	base := map[string]gitEntry{"fastassert.lock": lockOf(t, twoRoles, viewerA, adminG)}
	for _, c := range []struct {
		name, cfg, ptr string
		extra          sf
	}{
		{"new view", twoRoles, "viewer@extra/grant", sf{role: "viewer", view: "extra", tools: []any{tool("grant", "")}}},
		{"new role", "schemaVersion: 1\nroles: [guest, viewer, admin]\n", "guest/grant", sf{role: "guest", tools: []any{tool("grant", "")}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			run := []sf{viewerA, c.extra, adminG}
			code, stdout, stderr := runCICase(t, ciCase{base: base,
				head: map[string]gitEntry{"fastassert.lock": lockOf(t, c.cfg, run...), "fastassert.yaml": yamlOf(c.cfg)},
				run:  run, args: []string{"--ci", "--base", "BASE"}})
			loc := strings.Replace(c.ptr, "/", " › ", 1)
			if code != 1 || !strings.Contains(stdout, "\n  MCP02.roles.gained-visibility: A tool is newly visible to a role below the top role\n") ||
				!strings.Contains(stdout, "\n    "+loc+"  [from-higher-role]  fastassert.lock:") {
				t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
			}
			// With --all the pointer prints after the location.
			code, stdout, stderr = runCICase(t, ciCase{base: base,
				head: map[string]gitEntry{"fastassert.lock": lockOf(t, c.cfg, run...), "fastassert.yaml": yamlOf(c.cfg)},
				run:  run, args: []string{"--ci", "--base", "BASE", "--all"}})
			if code != 1 || !regexp.MustCompile(`\n    `+regexp.QuoteMeta(loc)+`  \[from-higher-role\]  fastassert\.lock:\d+  `+regexp.QuoteMeta(c.ptr)+`\n`).MatchString(stdout) {
				t.Fatalf("--all: exit %d stdout %q stderr %q", code, stdout, stderr)
			}
		})
	}
}

// TestAuditTwentyRolesRemoved (C2): at the per-rule cap, 20 removed roles all print as findings,
// each role once as a location line, and no reason line repeats them.
func TestAuditTwentyRolesRemoved(t *testing.T) {
	code, stdout, stderr := runCICase(t, manyRolesRemoved(t, 20))
	if code != 1 || strings.Contains(stdout, " more MCP02.roles.role-removed") {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	for i := range 20 {
		r := fmt.Sprintf("r%02d", i)
		if n := strings.Count(stdout, "\n    "+r+"  fastassert.lock:"); n != 1 {
			t.Errorf("%s: %d location lines, want 1", r, n)
		}
		if strings.Contains(stdout, "role \""+r+"\" is in the base") {
			t.Errorf("%s: a reason line repeats the finding", r)
		}
	}
}

// manyRolesRemoved: the base lockfile has viewer and n more roles, HEAD's viewer only.
func manyRolesRemoved(t *testing.T, n int) ciCase {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	roles := []string{"viewer"}
	files := []sf{viewerA}
	for i := range n {
		r := fmt.Sprintf("r%02d", i)
		roles = append(roles, r)
		files = append(files, sf{role: r, tools: []any{tool("t", "")}})
	}
	cfg := "schemaVersion: 1\nroles: [" + strings.Join(roles, ", ") + "]\n"
	return ciCase{
		base: map[string]gitEntry{"fastassert.lock": lockOf(t, cfg, files...)},
		head: map[string]gitEntry{"fastassert.lock": lockOf(t, "", viewerA)},
		run:  []sf{viewerA}, args: []string{"--ci", "--base", "BASE"},
	}
}

// TestAuditManyRolesRemoved (C2): the text output shows 20 findings per rule, so above 20 removed
// roles every reason line prints as before and every role is named.
func TestAuditManyRolesRemoved(t *testing.T) {
	code, stdout, stderr := runCICase(t, manyRolesRemoved(t, 21))
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	for i := range 21 {
		r := fmt.Sprintf("r%02d", i)
		if !strings.Contains(stdout, "\n  role \""+r+"\" is in the base fastassert.lock and was removed\n") {
			t.Errorf("stdout lacks the reason line for %s: %q", r, stdout)
		}
	}
	if !strings.Contains(stdout, "\n    and 1 more MCP02.roles.role-removed; --all lists them\n") {
		t.Errorf("stdout %q", stdout)
	}
}

// TestAuditDestructiveVisibleLow (local): a destructive tool the lower role sees fails the run.
func TestAuditDestructiveVisibleLow(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, twoRoles)
	drop := map[string]any{"name": "drop_table", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"destructiveHint": true}}
	files := []sf{{role: "viewer", tools: []any{drop}}, {role: "admin", tools: []any{drop}}}
	seedLock(t, dir, files...)
	newRun(t, dir, files...)
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 1 || statusLine(stdout) != "fastassert.lock: match" ||
		!strings.Contains(stdout, "\n  MCP02.roles.destructive-visible-low: A destructive tool is visible to a role below the top role\n"+
			"    viewer › drop_table  [destructive-hint]  fastassert.lock:9\n") ||
		strings.Contains(stdout, "admin › drop_table") {
		t.Fatalf("exit %d stdout %q", code, stdout)
	}
	// With --all the pointer prints: the viewer's, never the admin's (exactly admin/drop_table; its
	// INFO additional-properties pointer admin/drop_table#/inputSchema is another finding).
	code, stdout, _ = auditIn(t, dir, noEnv, "--all")
	if code != 1 || !strings.Contains(stdout, "    viewer › drop_table  [destructive-hint]  fastassert.lock:9  viewer/drop_table\n") ||
		strings.Contains(stdout, "  admin/drop_table\n") || strings.Contains(stdout, "admin › drop_table  [destructive-") {
		t.Fatalf("--all: exit %d stdout %q", code, stdout)
	}
}

// TestAuditRolesNoOrderNote (C6): in CI with no role order in the base (no roles: in its config,
// no base lockfile), HEAD's lockfile order is not trusted: the tool rules are skipped, and audit
// says so once.
func TestAuditRolesNoOrderNote(t *testing.T) {
	del := []any{tool("delete_x", "")}
	files := []sf{{role: "viewer", tools: del}, {role: "admin", tools: del}}
	headLock := lockOf(t, "schemaVersion: 1\nroles: [admin, viewer]\n", files...)
	for _, c := range []struct {
		name     string
		base     map[string]gitEntry
		note     bool
		findings bool
	}{
		{"no order in the base", map[string]gitEntry{"README": yamlOf("x")}, true, false},
		{"base config declares the order", map[string]gitEntry{"fastassert.yaml": yamlOf(twoRoles)}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, stdout, stderr := runCICase(t, ciCase{base: c.base, head: map[string]gitEntry{"fastassert.lock": headLock},
				run: files, args: []string{"--ci", "--base", "BASE", "--init", "--all"}})
			note := "\nroles rules skipped: no role order in the base (declare roles: in fastassert.yaml)\n"
			if strings.Contains(stdout, note) != c.note || strings.Count(stdout, "roles rules skipped") > 1 ||
				strings.Contains(stdout, "MCP02.roles.destructive-visible-low") != c.findings {
				t.Fatalf("stdout %q stderr %q", stdout, stderr)
			}
			if c.findings && (!strings.Contains(stdout, "  viewer/delete_x\n") || !strings.Contains(stdout, "\n    viewer › delete_x  ")) {
				t.Fatalf("stdout %q", stdout)
			}
		})
	}
}
