package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Rules in audit (cli#19): the SURFACE family runs after the gate, on the trusted config only.

var paginated = []surface.Evidence{{RuleID: surface.RulePaginationUnbounded, Kind: "tools"}}

func metaTools() sf {
	return sf{role: "viewer", tools: []any{tool("read_file", ""), tool("search_tools", "")}}
}

func TestAuditProgressiveDiscovery(t *testing.T) {
	for _, c := range []struct {
		name, cfg, heading string
		want               int
	}{
		{"default failOn high", "", "MEDIUM: 1, below failOn high", 0},
		{"failOn medium", "schemaVersion: 1\nci:\n  failOn: medium\n", "MEDIUM: 1 failing (failOn medium)", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.cfg != "" {
				writeConfig(t, dir, c.cfg)
			}
			seedLock(t, dir, metaTools())
			newRun(t, dir, metaTools())
			code, stdout, _ := auditIn(t, dir, noEnv)
			// Added for cli#54: the {type: object} fixtures also give two INFO additional-properties findings (folded into one line), so 3 findings.
			if code != c.want || statusLine(stdout) != "fastassert.lock: match" ||
				!strings.Contains(stdout, "\n"+c.heading+"\n  SURFACE.progressive-discovery: ") ||
				!strings.Contains(stdout, "\ninfo: 2 hidden (MCP02.schema.additional-properties 2); --all shows them\n") ||
				!strings.Contains(stdout, "\n    search_tools  fastassert.lock:") || !strings.Contains(stdout, "\nfindings: 3 (") {
				t.Fatalf("exit %d, want %d; stdout %q", code, c.want, stdout)
			}
			// The pointer prints with --all.
			if _, stdout, _ = auditIn(t, dir, noEnv, "--all"); !locLine(stdout, "search_tools", "", "viewer/search_tools", false) {
				t.Fatalf("--all: stdout %q", stdout)
			}
		})
	}
}

// locLine reports whether stdout has a location line for loc: with [detail] when detail is set,
// any lockfile line, then the pointer when ptr is set, and [suppressed] when suppressed (else
// the line ends after the pointer, or after the file when ptr is empty).
func locLine(stdout, loc, detail, ptr string, suppressed bool) bool {
	re := `\n    ` + regexp.QuoteMeta(loc)
	if detail != "" {
		re += `  \[` + regexp.QuoteMeta(detail) + `\]`
	}
	re += `  fastassert\.lock(:\d+)?`
	if ptr != "" {
		re += `  ` + regexp.QuoteMeta(ptr)
	}
	if suppressed {
		re += `  \[suppressed\]`
	}
	return regexp.MustCompile(re + `\n`).MatchString(stdout)
}

func TestAuditSurfaceOnlyRunsNoRules(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: medium\n")
	seedLock(t, dir, metaTools())
	newRun(t, dir, metaTools())
	code, stdout, _ := auditIn(t, dir, noEnv, "--surface-only")
	if code != 0 || stdout != "fastassert.lock: match\n" {
		t.Fatalf("exit %d stdout %q, want 0 and only the status", code, stdout)
	}
	// The helper's CI call: no note either; the helper puts audit's output in its message.
	ci := envOf(map[string]string{"CI": "true"})
	code, stdout, _ = auditIn(t, dir, ci, "--surface-only", "--role", "viewer")
	if code != 0 || firstLine(stdout) != "fastassert.lock: match" || strings.Contains(stdout, "rules:") || strings.Contains(stdout, "SURFACE.") {
		t.Fatalf("CI helper call: exit %d stdout %q", code, stdout)
	}
}

// TestAuditGateExitNotLowered: a failing gate keeps its exit when findings below failOn print.
func TestAuditGateExitNotLowered(t *testing.T) {
	dir := t.TempDir()
	seedLock(t, dir, metaTools())
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("read_file", ""), tool("search_tools", ""), tool("z", "")}})
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" || !strings.Contains(stdout, "\nMEDIUM: 1, below failOn high\n  SURFACE.progressive-discovery: ") {
		t.Fatalf("exit %d stdout %q, want 1, changed, with the finding", code, stdout)
	}
}

func TestAuditPaginationHigh(t *testing.T) {
	dir := t.TempDir()
	run := sf{role: "viewer", tools: []any{tool("read_file", "")}, evidence: paginated}
	seedLock(t, dir, run)
	newRun(t, dir, run)
	code, stdout, _ := auditIn(t, dir, noEnv)
	// The role#/tools shape prints the role, and its pointer always (the tail does not collapse).
	if code != 1 || statusLine(stdout) != "fastassert.lock: match" || !strings.Contains(stdout, "\nHIGH: 1 failing (failOn high)\n  SURFACE.pagination-unbounded: ") ||
		!locLine(stdout, "viewer", "", "viewer#/tools", false) {
		t.Fatalf("exit %d stdout %q, want 1 with the finding", code, stdout)
	}
	if _, stdout, _ = auditIn(t, dir, noEnv, "--all"); !locLine(stdout, "viewer", "", "viewer#/tools", false) {
		t.Fatalf("--all: stdout %q", stdout)
	}
}

func TestAuditRefreshNeededInfo(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: info\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": []any{"object"}}}}})
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 0 || statusLine(stdout) != "fastassert.lock: refresh-needed" || !strings.Contains(stdout, "\ninfo: 2 hidden (MCP02.schema.additional-properties 1, SURFACE.refresh-needed 1); --all shows them\n") ||
		!strings.Contains(stdout, "0 at or above info") {
		t.Fatalf("exit %d stdout %q, want 0 with an info finding", code, stdout)
	}
}

func TestAuditSuppressionAndIgnore(t *testing.T) {
	t.Run("suppressed on its expiry day", func(t *testing.T) {
		orig := now
		t.Cleanup(func() { now = orig })
		now = func() time.Time { return time.Date(2026, 11, 20, 23, 59, 0, 0, time.UTC) }
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: medium\nsuppressions:\n"+
			"  - rule: SURFACE.progressive-discovery\n    location: viewer/search_tools\n    reason: r\n    expires: 2026-11-20\n")
		seedLock(t, dir, metaTools())
		newRun(t, dir, metaTools())
		code, stdout, _ := auditIn(t, dir, noEnv)
		if code != 0 || !strings.Contains(stdout, "\nsuppressed: 1 (SURFACE.progressive-discovery 1); --all shows them\n") {
			t.Fatalf("exit %d stdout %q, want 0 and suppressed", code, stdout)
		}
		if code, stdout, _ = auditIn(t, dir, noEnv, "--all"); code != 0 || !locLine(stdout, "search_tools", "", "viewer/search_tools", true) {
			t.Fatalf("--all: exit %d stdout %q, want 0 and suppressed", code, stdout)
		}
	})
	t.Run("ignoreTools makes it info", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\nignoreTools: [search_tools]\nci:\n  failOn: medium\n")
		seedLock(t, dir, metaTools())
		newRun(t, dir, metaTools())
		code, stdout, _ := auditIn(t, dir, noEnv)
		if code != 0 || !strings.Contains(stdout, "\ninfo: 3 hidden (MCP02.schema.additional-properties 2, SURFACE.progressive-discovery 1); --all shows them\n") {
			t.Fatalf("exit %d stdout %q, want 0 and an info finding", code, stdout)
		}
	})
}

// An expired suppression no longer applies, and stderr says so; stdout and the exit code are
// those of a config without it (cli#21).
func TestAuditExpiredSuppressionNote(t *testing.T) {
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC) }
	const base = "schemaVersion: 1\nci:\n  failOn: medium\n"
	audit := func(cfg string, args ...string) (int, string, string) {
		dir := t.TempDir()
		writeConfig(t, dir, cfg)
		seedLock(t, dir, metaTools())
		newRun(t, dir, metaTools())
		return auditIn(t, dir, noEnv, args...)
	}
	supp := func(loc, expires string) string {
		return "  - rule: SURFACE.progressive-discovery\n    location: " + loc + "\n    reason: r\n    expires: " + expires + "\n"
	}
	wantCode, wantOut, _ := audit(base)
	code, out, errb := audit(base + "suppressions:\n" + supp("viewer/search_tools", "2026-11-20") + supp("viewer/other", "2026-11-21"))
	if code != 1 || code != wantCode || out != wantOut {
		t.Errorf("exit %d stdout %q, want %d %q", code, out, wantCode, wantOut)
	}
	const note = `note: the suppression of SURFACE.progressive-discovery at "viewer/search_tools" expired on 2026-11-20 and no longer applies` + "\n"
	if strings.Count(errb, note) != 1 {
		t.Errorf("stderr %q, want one %q", errb, note)
	}
	if strings.Contains(errb, "viewer/other") {
		t.Errorf("a live suppression is noted: %q", errb)
	}
}

func TestAuditRoleScope(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, twoRoles)
	viewer := sf{role: "viewer", tools: []any{tool("read_file", "")}}
	admin := sf{role: "admin", tools: []any{tool("search_tools", "")}}
	seedLock(t, dir, viewer, admin)
	newRun(t, dir, viewer, admin)
	code, stdout, _ := auditIn(t, dir, noEnv, "--role", "viewer")
	if code != 0 || strings.Contains(stdout, "SURFACE.") {
		t.Fatalf("exit %d stdout %q, want 0 and no finding for admin", code, stdout)
	}
}

func TestAuditWriteFirstWithHigh(t *testing.T) {
	dir := t.TempDir()
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("read_file", "")}, evidence: paginated})
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 1 || statusLine(stdout) != "fastassert.lock: write-first" || !strings.Contains(stdout, "\nHIGH: 1 failing (failOn high)\n  SURFACE.pagination-unbounded: ") {
		t.Fatalf("exit %d stdout %q, want 1 after writing", code, stdout)
	}
	if _, err := os.Stat(lockPath(dir)); err != nil {
		t.Fatalf("the lockfile was not written: %v", err)
	}
}

func TestAuditCIRules(t *testing.T) {
	gate := []string{"--ci", "--base", "BASE"}
	lockMeta := lockOf(t, "", metaTools())
	pag := sf{role: "viewer", tools: []any{tool("read_file", "")}, evidence: paginated}
	cases := []ciCase{
		{name: "base config decides discovery", base: map[string]gitEntry{"fastassert.lock": lockMeta},
			head: map[string]gitEntry{"fastassert.lock": lockMeta, "fastassert.yaml": yamlOf("schemaVersion: 1\ndiscovery: all-enabled\n")},
			run:  []sf{metaTools()}, args: gate, want: 0, status: "match",
			stdoutHas:   []string{"GATE.config-loosened high: ", "\nMEDIUM: 1, below failOn high\n  SURFACE.progressive-discovery: "},
			stdoutLacks: []string{"discovery: all-enabled (declared"}}, // cli#84: HEAD's config is not the audit's
		{name: "no base config uses defaults", base: map[string]gitEntry{"fastassert.lock": lockOf(t, "", pag)},
			head: map[string]gitEntry{"fastassert.lock": lockOf(t, "", pag)},
			run:  []sf{pag}, args: gate, want: 1, status: "match", stdoutHas: []string{"\nHIGH: 1 failing (failOn high)\n  SURFACE.pagination-unbounded: "}},
		{name: "base config silences discovery",
			base: map[string]gitEntry{"fastassert.lock": lockMeta, "fastassert.yaml": yamlOf("schemaVersion: 1\ndiscovery: all-enabled\n")},
			head: map[string]gitEntry{"fastassert.lock": lockMeta, "fastassert.yaml": yamlOf("schemaVersion: 1\ndiscovery: all-enabled\n")},
			run:  []sf{metaTools()}, args: gate, want: 0, status: "match",
			stdoutHas: []string{"\ndiscovery: all-enabled (declared by config, not verified)\n"}},
		{name: "gate refusal keeps exit 4", base: map[string]gitEntry{"fastassert.lock": lockMeta},
			head: map[string]gitEntry{"README": yamlOf("x")},
			run:  []sf{metaTools()}, args: gate, want: 4, status: "lockfile-deleted",
			stdoutHas: []string{"\nMEDIUM: 1, below failOn high\n  SURFACE.progressive-discovery: "}},
		{name: "surface-only with --base says rules did not run", base: map[string]gitEntry{"fastassert.lock": lockMeta},
			head: map[string]gitEntry{"fastassert.lock": lockMeta},
			run:  []sf{metaTools()}, args: append(slices.Clone(gate), "--surface-only"), want: 0, status: "match",
			stdoutHas: []string{"audited: base ", "rules: not run (--surface-only)"}},
		{name: "--all with --base prints the info findings", base: map[string]gitEntry{"fastassert.lock": lockMeta},
			head: map[string]gitEntry{"fastassert.lock": lockMeta},
			run:  []sf{metaTools()}, args: append(slices.Clone(gate), "--all"), want: 0, status: "match",
			stdoutHas: []string{"\nINFO: 2\n  MCP02.schema.additional-properties: ", "\nMEDIUM: 1, below failOn high\n  SURFACE.progressive-discovery: "}},
		{name: "CI without --base runs no rules", reader: "fake",
			run: []sf{metaTools()}, args: []string{"--ci", "--role", "viewer"}, want: 1, status: "changed",
			stdoutHas: []string{"rules: not run (CI without --base)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := runCICase(t, c)
			if code != c.want || statusLine(stdout) != "fastassert.lock: "+c.status {
				t.Errorf("exit %d (want %d) stdout %q stderr %q", code, c.want, stdout, stderr)
			}
			for _, s := range c.stdoutHas {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout %q lacks %q", stdout, s)
				}
			}
			for _, s := range c.stdoutLacks {
				if strings.Contains(stdout, s) {
					t.Errorf("stdout %q has %q", stdout, s)
				}
			}
			if (strings.Contains(c.name, "without --base") || strings.Contains(c.name, "silences") ||
				strings.Contains(c.name, "surface-only")) && strings.Contains(stdout, "SURFACE.") {
				t.Errorf("unexpected finding: %q", stdout)
			}
		})
	}
}

// TestAuditCISuppressionFromHeadIgnored: a suppression the change adds to its own config does
// not apply in CI. The clock is pinned so the suppression is live; otherwise an expired one
// would pass this test whichever config audit read.
func TestAuditCISuppressionFromHeadIgnored(t *testing.T) {
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC) }
	lockMeta := lockOf(t, "", metaTools())
	failOnMedium := "schemaVersion: 1\nci:\n  failOn: medium\n"
	supp := failOnMedium + "suppressions:\n  - rule: SURFACE.progressive-discovery\n    location: viewer/search_tools\n    reason: r\n    expires: 2026-12-01\n"
	for _, c := range []struct {
		name       string
		base, head string
		want       int
		has        string
	}{
		{"added in HEAD: not applied", failOnMedium, supp, 1, "\nMEDIUM: 1 failing (failOn medium)\n  SURFACE.progressive-discovery: "},
		{"in the base: applied", supp, supp, 0, "\nsuppressed: 1 (SURFACE.progressive-discovery 1); --all shows them\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := runCICase(t, ciCase{
				base: map[string]gitEntry{"fastassert.lock": lockMeta, "fastassert.yaml": yamlOf(c.base)},
				head: map[string]gitEntry{"fastassert.lock": lockMeta, "fastassert.yaml": yamlOf(c.head)},
				run:  []sf{metaTools()}, args: []string{"--ci", "--base", "BASE"},
			})
			if code != c.want || !strings.Contains(stdout, c.has) || strings.Contains(stdout, "\nsuppressed: ") != (c.want == 0) {
				t.Fatalf("exit %d (want %d) stdout %q stderr %q", code, c.want, stdout, stderr)
			}
		})
	}
}

// Schema family (cli#54) in audit.

func readFileTool(path map[string]any) map[string]any {
	return map[string]any{"name": "read_file", "inputSchema": map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{"path": path},
	}}
}

func widenedRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	seedLock(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string", "pattern": "^/srv/[a-z]+$"})}})
	newRun(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}})
	return dir
}

const widenedPtr = "viewer/read_file#/inputSchema/properties/path"

func TestAuditWidenedFails(t *testing.T) {
	dir := widenedRepo(t)
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 1 || !strings.Contains(stdout, "\nHIGH: 1 failing (failOn high)\n  MCP02.schema.widened: ") || !strings.Contains(stdout, "\n    read_file › path  ") ||
		!strings.Contains(stdout, "1 at or above high") {
		t.Fatalf("exit %d stdout %q, want 1 with widened high at %s", code, stdout, widenedPtr)
	}
	if code, stdout, _ = auditIn(t, dir, noEnv, "--all"); code != 1 || !strings.Contains(stdout, "  "+widenedPtr+"\n") {
		t.Fatalf("--all: exit %d stdout %q, want the pointer %s", code, stdout, widenedPtr)
	}
}

func TestAuditSchemaSurfaceOnly(t *testing.T) {
	dir := widenedRepo(t)
	code, stdout, _ := auditIn(t, dir, noEnv, "--surface-only")
	if code != 1 || !strings.Contains(stdout, "\n    changed read_file: inputSchema\n") || strings.Contains(stdout, "MCP02.schema") {
		t.Fatalf("exit %d stdout %q, want no schema line", code, stdout)
	}
}

// TestAuditHelperStdoutExact (cli#102): the helpers put --surface-only stdout in their failure
// message, so its bytes are pinned whole: no verdict, no header, the change block, and for a
// write the blank line before the summary.
func TestAuditHelperStdoutExact(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		args  []string
		exit  int
		want  string
	}{
		{"tool added", func(t *testing.T, dir string) {
			seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
			newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), tool("b", "")}})
		}, []string{"--surface-only"}, 1, "fastassert.lock: changed\n\nchanges: 1 fail the gate\n  viewer: 1 added\n    added b\n"},
		{"schema widened", func(t *testing.T, dir string) {
			seedLock(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string", "pattern": "^/srv/[a-z]+$"})}})
			newRun(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}})
		}, []string{"--surface-only"}, 1, "fastassert.lock: changed\n\nchanges: 1 fail the gate\n  viewer: 1 changed\n    changed read_file: inputSchema\n"},
		{"write-first", func(t *testing.T, dir string) {
			newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
		}, []string{"--surface-only", "--role", "viewer"}, 0, "fastassert.lock: write-first\n\nrole-added 1\ntool-added 1\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			c.setup(t, dir)
			code, stdout, stderr := auditIn(t, dir, noEnv, c.args...)
			if code != c.exit || stdout != c.want {
				t.Errorf("exit %d stdout %q stderr %q, want %d %q", code, stdout, stderr, c.exit, c.want)
			}
		})
	}
}

func TestSchemaSuppression(t *testing.T) {
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }
	// A suppression on the widened pointer marks it suppressed; the exit follows report.Exit.
	dir := widenedRepo(t)
	writeConfig(t, dir, "schemaVersion: 1\nsuppressions:\n  - rule: MCP02.schema.widened\n    location: "+widenedPtr+
		"\n    reason: r\n    expires: 2026-11-20\n")
	code, stdout, stderr := auditIn(t, dir, noEnv)
	// The widened finding is the pointer's winner, so nothing else fires there. The exit stays 1
	// only because the gate itself reports tool-changed; no finding counts toward failOn.
	if code != 1 || !strings.Contains(stdout, "1 suppressed, 0 at or above high") || !strings.Contains(stdout, "\nsuppressed: 1 (MCP02.schema.widened 1); --all shows them\n") {
		t.Fatalf("exit %d stdout %q stderr %q, want the widened finding suppressed", code, stdout, stderr)
	}
	code, stdout, stderr = auditIn(t, dir, noEnv, "--all")
	if code != 1 || !strings.Contains(stdout, "\nHIGH: 1 suppressed (failOn high)\n  MCP02.schema.widened: ") || !strings.Contains(stdout, "  "+widenedPtr+"  [suppressed]\n") {
		t.Fatalf("--all: exit %d stdout %q stderr %q, want the widened finding suppressed", code, stdout, stderr)
	}

	// Suppressing the precedence winner (path-unbounded) does not bring back unconstrained-string.
	dir = t.TempDir()
	bare := sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}}
	seedLock(t, dir, bare)
	newRun(t, dir, bare)
	code, stdout, _ = auditIn(t, dir, noEnv)
	if code != 1 || !strings.Contains(stdout, "\nHIGH: 1 failing (failOn high)\n  MCP02.schema.path-unbounded: ") || strings.Contains(stdout, "unconstrained-string") {
		t.Fatalf("baseline: exit %d stdout %q, want path-unbounded only", code, stdout)
	}
	writeConfig(t, dir, "schemaVersion: 1\nsuppressions:\n  - rule: MCP02.schema.path-unbounded\n    location: "+widenedPtr+
		"\n    reason: r\n    expires: 2026-11-20\n")
	code, stdout, _ = auditIn(t, dir, noEnv)
	if code != 0 || !strings.Contains(stdout, "\nsuppressed: 1 (MCP02.schema.path-unbounded 1); --all shows them\n") || strings.Contains(stdout, "unconstrained-string") {
		t.Fatalf("suppressed: exit %d stdout %q, want 0, suppressed, no unconstrained-string", code, stdout)
	}
	code, stdout, _ = auditIn(t, dir, noEnv, "--all")
	if code != 0 || !strings.Contains(stdout, "  "+widenedPtr+"  [suppressed]\n") || strings.Contains(stdout, "unconstrained-string") {
		t.Fatalf("suppressed --all: exit %d stdout %q, want 0, suppressed, no unconstrained-string", code, stdout)
	}
}

// Schema severities after the cli#21 sample (cli#99).

func fetchTool(url map[string]any) map[string]any {
	return map[string]any{"name": "fetch", "inputSchema": map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{"url": url},
	}}
}

const fetchPtr = "viewer/fetch#/inputSchema/properties/url"

// TestAuditURLMedium: url-unbounded is MEDIUM, so the default failOn high prints it and passes;
// failOn: medium fails on it.
func TestAuditURLMedium(t *testing.T) {
	for _, c := range []struct {
		name, cfg, heading string
		want               int
	}{
		{"default failOn high", "", "MEDIUM: 1, below failOn high", 0},
		{"failOn medium", "schemaVersion: 1\nci:\n  failOn: medium\n", "MEDIUM: 1 failing (failOn medium)", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.cfg != "" {
				writeConfig(t, dir, c.cfg)
			}
			run := sf{role: "viewer", tools: []any{fetchTool(map[string]any{"type": "string"})}}
			seedLock(t, dir, run)
			newRun(t, dir, run)
			code, stdout, _ := auditIn(t, dir, noEnv)
			if code != c.want || statusLine(stdout) != "fastassert.lock: match" ||
				!strings.Contains(stdout, "\n"+c.heading+"\n  MCP02.schema.url-unbounded: ") || !locLine(stdout, "fetch › url", "no-pattern", "", false) {
				t.Fatalf("exit %d, want %d; stdout %q", code, c.want, stdout)
			}
			if code, stdout, _ = auditIn(t, dir, noEnv, "--all"); code != c.want || !locLine(stdout, "fetch › url", "no-pattern", fetchPtr, false) {
				t.Fatalf("--all: exit %d, want %d; stdout %q", code, c.want, stdout)
			}
		})
	}
}

// TestAuditSuppressedURLKeepsWidened: precedence runs before suppressions, and a MEDIUM widened
// now outranks url-unbounded, so suppressing url-unbounded at a pointer does not hide a widened
// (cannot-prove-narrower) finding there.
func TestAuditSuppressedURLKeepsWidened(t *testing.T) {
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: medium\nsuppressions:\n  - rule: MCP02.schema.url-unbounded\n    location: "+fetchPtr+
		"\n    reason: r\n    expires: 2026-12-01\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{fetchTool(map[string]any{"type": "string", "pattern": "^https://"})}})
	newRun(t, dir, sf{role: "viewer", tools: []any{fetchTool(map[string]any{"type": "string", "pattern": "^https?://"})}})
	code, stdout, stderr := auditIn(t, dir, noEnv)
	if code != 1 || !strings.Contains(stdout, "\nMEDIUM: 1 failing (failOn medium)\n  MCP02.schema.widened: ") || !strings.Contains(stdout, "[cannot-prove-narrower]") ||
		strings.Contains(stdout, "url-unbounded") || strings.Contains(stdout, "\nsuppressed: ") {
		t.Fatalf("exit %d stdout %q stderr %q, want the widened finding, unsuppressed", code, stdout, stderr)
	}
	// With --all every finding prints: none at fetchPtr is suppressed, and no url-unbounded.
	code, stdout, stderr = auditIn(t, dir, noEnv, "--all")
	if code != 1 || !strings.Contains(stdout, "  "+fetchPtr+"\n") || strings.Contains(stdout, "url-unbounded") {
		t.Fatalf("--all: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	for _, l := range strings.Split(stdout, "\n") {
		if strings.Contains(l, fetchPtr) && strings.Contains(l, "[suppressed]") {
			t.Errorf("--all: a suppressed finding at %s: %q", fetchPtr, l)
		}
	}
}
