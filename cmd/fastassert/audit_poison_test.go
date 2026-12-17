package main

import (
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// TestAuditPoisonExit (cli#56): at the default failOn high, a bidi override and a skipped tool
// name fail the run; a sensitive path (LOW) alone does not. Hidden runes print escaped.
func TestAuditPoisonExit(t *testing.T) {
	for _, c := range []struct {
		name  string
		files sf
		want  int
		has   string
	}{
		{"bidi fails", sf{role: "viewer", tools: []any{tool("a", "safe\u202Eevil")}}, 1, "\nHIGH: 1 failing (failOn high)\n  MCP03.poison.hidden-unicode: "},
		{"sensitive path passes", sf{role: "viewer", tools: []any{tool("a", "reads ~/.ssh/config")}}, 0, "\nLOW: 1, below failOn high\n  MCP03.poison.sensitive-path: "},
		{"skipped tool fails", sf{role: "viewer", tools: []any{tool("a", "")}, evidence: []surface.Evidence{{
			RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "ns.tool", Digest: "sha256:" + strings.Repeat("0", 64)}}},
			1, "\nHIGH: 1 failing (failOn high)\n  MCP03.poison.tool-name-invalid: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			seedLock(t, dir, c.files)
			newRun(t, dir, c.files)
			code, stdout, stderr := auditIn(t, dir, noEnv)
			if code != c.want || !strings.Contains(stdout, c.has) {
				t.Errorf("exit %d (want %d) stdout %q stderr %q", code, c.want, stdout, stderr)
			}
			if strings.ContainsRune(stdout, 0x202E) {
				t.Errorf("stdout carries a raw bidi override: %q", stdout)
			}
		})
	}
}
