package main

import (
	"os"
	"strings"
	"testing"
)

// newerLock seeds a lockfile, then rewrites it as one from a newer fastassert: schemaVersion 2
// and a key this binary does not know (cli#86).
func newerLock(t *testing.T, dir string) string {
	t.Helper()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	raw := readFile(t, lockPath(dir))
	if !strings.Contains(raw, `"schemaVersion": 1,`) {
		t.Fatalf("seeded lockfile has no schemaVersion line:\n%s", raw)
	}
	raw = strings.Replace(raw, `"schemaVersion": 1,`, `"schemaVersion": 2,`+"\n  \"instructions\": [],", 1)
	if err := os.WriteFile(lockPath(dir), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestLockUpdateRefusesNewerLockfile: lock --update never rewrites a lockfile written by a newer
// fastassert (it would drop what that version added); it exits 2 and names the upgrade.
func TestLockUpdateRefusesNewerLockfile(t *testing.T) {
	dir := t.TempDir()
	before := newerLock(t, dir)
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), tool("b", "")}})
	code, _, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 2 || !strings.Contains(stderr, "upgrade fastassert") || strings.Contains(stderr, "rewriting") {
		t.Errorf("exit %d stderr %q, want 2 and the upgrade line", code, stderr)
	}
	if got := readFile(t, lockPath(dir)); got != before {
		t.Errorf("the newer lockfile was changed:\n%s", got)
	}
}

// TestAuditNewerLockfile: audit reports a newer lockfile as unreadable (exit 2), with a reason
// that says to upgrade, never to run lock --update.
func TestAuditNewerLockfile(t *testing.T) {
	dir := t.TempDir()
	newerLock(t, dir)
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	code, stdout, stderr := auditIn(t, dir, noEnv)
	if code != 2 || !strings.Contains(stdout, "fastassert.lock: unreadable") ||
		!strings.Contains(stdout, "upgrade fastassert") || strings.Contains(stdout, "lock --update") {
		t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}
