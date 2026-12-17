package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// cli#102: the verdict line, --color, and what each stream carries.

// ourSGR is the closed set of SGR sequences audit may print: the styles, the reset, and the
// hint label's bold cyan (cli#109).
var ourSGR = regexp.MustCompile(`\x1b\[(?:1|1;31|31|33|34|2|0|1;36|1;32|32)m`)

// paintedLine is a line whose lead is painted: an indent of spaces, then one SGR pair around a
// lead, followed by ':', a space or the end of the line.
var paintedLine = regexp.MustCompile(`^( *)\x1b\[([0-9;]+)m([^\x1b]+)\x1b\[0m(?:[: ]|$)`)

// leadSGR is each closed-set lead's one style and indent (cli#109 Task 3); a rule ID of the
// embedded pack is bold after two spaces (paintOK).
var leadSGR = map[string]struct{ indent, sgr string }{
	"PASS": {"", "1;32"}, "FAIL": {"", "1;31"}, "ERROR": {"", "1;31"},
	"CRITICAL": {"", "1;31"}, "HIGH": {"", "31"}, "MEDIUM": {"", "33"}, "LOW": {"", "34"}, "INFO": {"", "2"}, "info": {"", "2"},
	"GATE.config-loosened high": {"", "31"}, "config info": {"", "2"}, "changes": {"", "1"}, "findings": {"", "1"},
	"fix:": {"    ", "32"},
}

// corePack is the embedded pack's rule IDs.
func corePack(t *testing.T) map[string]bool {
	t.Helper()
	pack, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for id := range pack {
		ids[id] = true
	}
	return ids
}

// paintOK reports whether lead may be painted with sgr after indent.
func paintOK(pack map[string]bool, indent, lead, sgr string) bool {
	if st, ok := leadSGR[lead]; ok {
		return st.indent == indent && st.sgr == sgr
	}
	return pack[lead] && indent == "  " && sgr == "1"
}

// leadLine is a plain line that starts with a lead audit paints: the verdict, a severity
// heading, the info count line, the gate and config lines, the failing-changes heading, the
// summary, a fix line, or a rule line (whose ID isLeadLine checks against the pack).
var leadLine = regexp.MustCompile(`^(?:(?:PASS|FAIL|ERROR): |(?:CRITICAL|HIGH|MEDIUM|LOW|INFO): |info: |GATE\.config-loosened high: |config info: |changes: [0-9]+ fail the gate(?: \([0-9]+ whitespace only\))?$|findings: |    fix:(?: |$)|  ([A-Za-z0-9.-]+): )`)

// isLeadLine reports whether l is a lead line; a rule line counts only for a pack ID.
func isLeadLine(pack map[string]bool, l string) bool {
	m := leadLine.FindStringSubmatch(l)
	return m != nil && (m[1] == "" || pack[m[1]])
}

// auditColorIn runs audit like auditIn, but stdout may carry our SGR set: it returns stdout raw
// and with our SGR stripped, and applies auditIn's checks to the stripped stdout and to stderr.
func auditColorIn(t *testing.T, dir string, getenv func(string) string, args ...string) (code int, raw, plain, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(append([]string{"audit"}, args...), strings.NewReader(""), &out, &errb, wd(dir), getenv)
	raw, stderr = out.String(), errb.String()
	plain = ourSGR.ReplaceAllString(raw, "")
	noRawStderr(t, stderr)
	noRawStderr(t, plain)
	if strings.Contains(raw, ghToken) || strings.Contains(stderr, ghToken) {
		t.Errorf("a stream carries the secret: stdout %q stderr %q", raw, stderr)
	}
	return code, raw, plain, stderr
}

// stubTTY makes isTerminal report tty for the rest of the test.
func stubTTY(t *testing.T, tty bool) {
	t.Helper()
	old := isTerminal
	isTerminal = func(io.Writer) bool { return tty }
	t.Cleanup(func() { isTerminal = old })
}

// stubGOOS sets goos for the rest of the test.
func stubGOOS(t *testing.T, os string) {
	t.Helper()
	old := goos
	goos = os
	t.Cleanup(func() { goos = old })
}

// TestAuditColorHostile (hostile first): server text that imitates our leads and SGR never gets
// painted and never becomes a lead; only our leads carry SGR, and the stripped output is the
// --color never output byte for byte. Tool names cannot carry ESC (surface refuses them), so the
// hostile name reaches audit the ways a server's can: a skipped tool's evidence key, a prompt
// name and a param name.
func TestAuditColorHostile(t *testing.T) {
	const name = "\x1b[1mPASS\x1b[0m: ok"
	str := map[string]any{"type": "string"}
	run := sf{role: "viewer",
		tools: []any{map[string]any{"name": "read_file", "description": "reads\n\x1b[31mHIGH: 0 failing",
			"inputSchema": map[string]any{"type": "object", "additionalProperties": false,
				"properties": map[string]any{"path": str, name: str, "fix: x": str, "MCP02.schema.x": str,
					"GATE.config-loosened high": str, "HIGH": str, "findings": str, "changes": str}}}},
		prompts: []any{map[string]any{"name": name}},
		evidence: []surface.Evidence{{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: name,
			Digest: "sha256:" + strings.Repeat("0", 64)}},
	}
	pack := corePack(t)
	for _, all := range []bool{false, true} {
		t.Run(fmt.Sprintf("all=%v", all), func(t *testing.T) {
			dir := t.TempDir()
			seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
			newRun(t, dir, run)
			extra := []string{}
			if all {
				extra = append(extra, "--all")
			}
			code, raw, plain, _ := auditColorIn(t, dir, noEnv, append([]string{"--color", "always"}, extra...)...)
			if code != 1 {
				t.Fatalf("exit %d stdout %q", code, raw)
			}
			lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
			// 1. Exactly one verdict lead, on line 1.
			verdicts := 0
			for i, l := range lines {
				if strings.HasPrefix(l, "PASS") || strings.HasPrefix(l, "FAIL") || strings.HasPrefix(l, "ERROR") {
					verdicts++
					if i != 0 {
						t.Errorf("a verdict lead on line %d: %q", i+1, l)
					}
				}
			}
			if verdicts != 1 || !strings.HasPrefix(lines[0], "FAIL: ") {
				t.Errorf("%d verdict leads, line 1 %q", verdicts, lines[0])
			}
			// 2. Every ESC is one of a pair around a closed-set lead at a line start, and every
			// lead line is painted.
			painted, leads := 0, 0
			for _, l := range strings.Split(raw, "\n") {
				n := strings.Count(l, "\x1b[")
				if n == 0 {
					continue
				}
				m := paintedLine.FindStringSubmatch(l)
				if n != 2 || m == nil || !paintOK(pack, m[1], m[3], m[2]) {
					t.Errorf("an SGR outside a painted lead: %q", l)
					continue
				}
				painted++
			}
			for _, l := range lines {
				if isLeadLine(pack, l) {
					leads++
				}
			}
			if strings.Count(raw, "\x1b[") != 2*painted || painted != leads || painted < 2 {
				t.Errorf("%d ESC, %d painted lines, %d lead lines:\n%s", strings.Count(raw, "\x1b["), painted, leads, raw)
			}
			// 3. The stripped output is the --color never output.
			_, never, _, _ := auditColorIn(t, dir, noEnv, append([]string{"--color", "never"}, extra...)...)
			if plain != never {
				t.Errorf("stripped output differs from --color never:\n%s\nwant\n%s", plain, never)
			}
			// 4. The server's ESC appears only escaped.
			if !strings.Contains(plain, `\x1b[1mPASS\x1b[0m: ok`) && !strings.Contains(plain, `"\x1b[1mPASS\x1b[0m: ok"`) {
				t.Errorf("the hostile name is not printed escaped:\n%s", plain)
			}
		})
	}
}

// TestUseColor: the auto rules and the explicit modes, row by row (D2, item 23; auto amended by
// cli#109 D1: a terminal in CI is coloured, and the --ci flag plays no part).
func TestUseColor(t *testing.T) {
	for _, c := range []struct {
		name   string
		fl     auditFlags
		tty    bool
		os     string
		env    map[string]string
		want   bool
		format string
	}{
		{name: "TTY", fl: auditFlags{color: "auto"}, tty: true, want: true},
		{name: "TTY, NO_COLOR=1", fl: auditFlags{color: "auto"}, tty: true, env: map[string]string{"NO_COLOR": "1"}},
		{name: "TTY, NO_COLOR empty", fl: auditFlags{color: "auto"}, tty: true, env: map[string]string{"NO_COLOR": ""}, want: true},
		{name: "TTY, TERM=dumb", fl: auditFlags{color: "auto"}, tty: true, env: map[string]string{"TERM": "dumb"}},
		{name: "TTY, CI=true", fl: auditFlags{color: "auto"}, tty: true, env: map[string]string{"CI": "true"}, want: true},
		{name: "TTY, --ci", fl: auditFlags{color: "auto", ci: true}, tty: true, want: true},
		{name: "not a TTY", fl: auditFlags{color: "auto"}},
		{name: "not a TTY, --ci, CI=true", fl: auditFlags{color: "auto", ci: true}, env: map[string]string{"CI": "true"}},
		{name: "not a TTY, GITHUB_ACTIONS=true", fl: auditFlags{color: "auto"}, env: map[string]string{"GITHUB_ACTIONS": "true"}, want: true},
		{name: "not a TTY, GITHUB_ACTIONS=true, NO_COLOR=1", fl: auditFlags{color: "auto"}, env: map[string]string{"GITHUB_ACTIONS": "true", "NO_COLOR": "1"}},
		{name: "json auto, GITHUB_ACTIONS=true", fl: auditFlags{color: "auto"}, env: map[string]string{"GITHUB_ACTIONS": "true"}, format: "json"},
		{name: "windows without WT_SESSION", fl: auditFlags{color: "auto"}, tty: true, os: "windows"},
		{name: "windows with WT_SESSION", fl: auditFlags{color: "auto"}, tty: true, os: "windows", env: map[string]string{"WT_SESSION": "x"}, want: true},
		{name: "always overrides", fl: auditFlags{color: "always"}, env: map[string]string{"NO_COLOR": "1", "CI": "true"}, want: true},
		{name: "never on a TTY", fl: auditFlags{color: "never"}, tty: true},
		{name: "never, GITHUB_ACTIONS=true", fl: auditFlags{color: "never"}, env: map[string]string{"GITHUB_ACTIONS": "true"}},
		{name: "json with always", fl: auditFlags{color: "always"}, format: "json"},
		{name: "sarif with always", fl: auditFlags{color: "always"}, format: "sarif"},
		{name: "json auto on a TTY", fl: auditFlags{color: "auto"}, tty: true, format: "json"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubTTY(t, c.tty)
			stubGOOS(t, cmpOr(c.os, "linux"))
			fl := c.fl
			fl.format = cmpOr(c.format, "text")
			if got := useColor(&fl, io.Discard, envOf(c.env)); got != c.want {
				t.Errorf("useColor = %v, want %v", got, c.want)
			}
		})
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// TestAuditColorCIEndToEnd (cli#109 D1, Review focus 2): a gate with CI=true alone and a piped
// stdout (an agent sandbox, a CI without one of the three variables) prints no colour, verdict
// line included; the same audit on a terminal, or in a GitHub Actions log, is coloured whatever
// --ci and CI say, and its stripped stdout is the plain one.
func TestAuditColorCIEndToEnd(t *testing.T) {
	stubGOOS(t, "linux")
	stubTTY(t, false)
	var c ciCase
	for _, cc := range ciCases(t) {
		if cc.name == "5 failOn raised, base approvers" {
			c = cc
		}
	}
	c.env = envOf(map[string]string{"CI": "true"})
	code, stdout, stderr := runCICase(t, c) // auditIn: no raw ESC on either stream
	if code != 1 || !strings.HasPrefix(stdout, "FAIL: fastassert.lock changed") || strings.Contains(stdout+stderr, "\x1b") {
		t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}

	dir := t.TempDir()
	changedFixture(t, dir)
	ci := []string{"--ci", "--role", "viewer"}
	_, plain, _ := auditIn(t, dir, envOf(map[string]string{"CI": "true"}), ci...)
	if !strings.HasPrefix(plain, "FAIL: ") {
		t.Fatalf("plain run: %q", plain)
	}
	for _, tc := range []struct {
		name string
		tty  bool
		env  map[string]string
	}{
		{name: "terminal, --ci, CI=true", tty: true, env: map[string]string{"CI": "true"}},
		{name: "pipe, --ci, CI and GITHUB_ACTIONS", env: map[string]string{"CI": "true", "GITHUB_ACTIONS": "true"}},
		{name: "pipe, --ci, CI and GITLAB_CI", env: map[string]string{"CI": "true", "GITLAB_CI": "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubTTY(t, tc.tty)
			code, raw, stripped, _ := auditColorIn(t, dir, envOf(tc.env), ci...)
			if code != 1 || !strings.HasPrefix(raw, "\x1b[1;31mFAIL\x1b[0m: ") || stripped != plain {
				t.Errorf("exit %d stdout %q, want painted and stripped equal to %q", code, raw, plain)
			}
		})
	}
}

// TestAuditColorJSON: --color never reaches a document or stderr.
func TestAuditColorJSON(t *testing.T) {
	stubTTY(t, true)
	stubGOOS(t, "linux")
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }
	for _, f := range docFormats {
		dir := t.TempDir()
		changedFixture(t, dir)
		_, plainDoc, plainErr := auditIn(t, dir, noEnv, "-f", f)
		code, stdout, stderr := auditIn(t, dir, noEnv, "-f", f, "--color", "always")
		if code != 1 || stdout != plainDoc || stderr != plainErr || strings.Contains(stdout+stderr, "\x1b") {
			t.Errorf("%s: exit %d stdout %q stderr %q, want the uncoloured %q %q", f, code, stdout, stderr, plainDoc, plainErr)
		}
	}
}

func TestAuditColorBadValue(t *testing.T) {
	for _, f := range []string{"text", "json", "sarif"} {
		for _, args := range [][]string{{"--color", "x"}, {"--color=x"}} {
			code, stdout, stderr := auditIn(t, t.TempDir(), noEnv, append([]string{"-f", f}, args...)...)
			if code != 2 || stdout != "" || stderr != "error: --color \"x\" is not one of auto, always, never\nhint: run fastassert audit --help\n" {
				t.Errorf("%s %v: exit %d stdout %q stderr %q", f, args, code, stdout, stderr)
			}
		}
	}
	code, stdout, _ := auditIn(t, t.TempDir(), noEnv, "--help")
	// cli#105, cli#109: the help lists the colour modes and the default, for the text format and
	// the stderr labels (messages).
	if code != 0 || !strings.Contains(stdout, "\n  --color <mode>         the mode of colour in the text format and messages:\n"+
		"                         auto (on a terminal or in a CI log that shows colour),\n"+
		"                         always or never (default \"auto\")\n") {
		t.Errorf("--help: exit %d stdout %q", code, stdout)
	}
}

// TestAuditVerdictLine: line 1 for each kind of verdict (item 4, 19).
func TestAuditVerdictLine(t *testing.T) {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	cosmetic := sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": []any{"object"}}}}}
	readFile := sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}}
	local := func(seed *sf, run sf, cfg string, args ...string) func(t *testing.T) (int, string) {
		return func(t *testing.T) (int, string) {
			dir := t.TempDir()
			if cfg != "" {
				writeConfig(t, dir, cfg)
			}
			if seed != nil {
				seedLock(t, dir, *seed)
			}
			newRun(t, dir, run)
			code, stdout, _ := auditIn(t, dir, noEnv, args...)
			return code, stdout
		}
	}
	ci := func(name string) func(t *testing.T) (int, string) {
		return func(t *testing.T) (int, string) {
			for _, c := range ciCases(t) {
				if c.name == name {
					code, stdout, _ := runCICase(t, c)
					return code, stdout
				}
			}
			t.Fatalf("no ciCase %q", name)
			return 0, ""
		}
	}
	critical := "schemaVersion: 1\nroles: [viewer, admin]\nci:\n  failOn: critical\n"
	for _, c := range []struct {
		name string
		run  func(t *testing.T) (int, string)
		exit int
		line string
	}{
		{"match", local(&viewerA, viewerA, ""), 0, "PASS: fastassert.lock match; no finding at or above high"},
		{"refresh-needed", local(&viewerA, cosmetic, ""), 0, "PASS: fastassert.lock refresh-needed; no finding at or above high"},
		{"changed with findings", changedRun, 1, "FAIL: fastassert.lock changed (1 failing change); 1 finding at or above high"},
		{"findings only", local(&readFile, readFile, ""), 1, "FAIL: fastassert.lock match; 1 finding at or above high"},
		{"write-first written", local(nil, viewerA, ""), 0, "PASS: fastassert.lock write-first (written); no finding at or above high"},
		{"CI without --base", ci("13 CI helper flow without --base"), 1, "FAIL: fastassert.lock changed (2 failing changes); rules not run"},
		{"unreadable", unreadableRun, 2, "ERROR: fastassert.lock unreadable (exit 2)"},
		{"scoped-in-ci", ci("7 --role with --base on a two-role base"), 4, "ERROR: fastassert.lock scoped-in-ci (exit 4)"},
		{"role removed, failOn critical", func(t *testing.T) (int, string) {
			code, stdout, _ := runCICase(t, roleRemovedCase(t, critical))
			return code, stdout
		}, 1, "FAIL: fastassert.lock changed (removed from the base); no finding at or above critical"},
		{"strict loosening", ci("5 failOn raised, base approvers"), 1, "FAIL: fastassert.lock changed (loosening needs approval); no finding at or above high"},
		{"role removed and strict loosening", ci("22 role removal with a strict loosening"), 1,
			"FAIL: fastassert.lock changed (removed from the base, loosening needs approval); 1 finding at or above high"},
		{"helper --surface-only", local(&viewerA, viewerA, "", "--surface-only"), 0, "fastassert.lock: match"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, stdout := c.run(t)
			if code != c.exit || firstLine(stdout) != c.line {
				t.Errorf("exit %d line 1 %q, want %d %q\n%s", code, firstLine(stdout), c.exit, c.line, stdout)
			}
		})
	}
}

func changedRun(t *testing.T) (int, string) {
	dir := t.TempDir()
	changedFixture(t, dir)
	code, stdout, _ := auditIn(t, dir, noEnv)
	return code, stdout
}

func unreadableRun(t *testing.T) (int, string) {
	dir := t.TempDir()
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	if err := os.WriteFile(lockPath(dir), []byte("<<<<<<< ours\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := auditIn(t, dir, noEnv)
	return code, stdout
}

// TestVerdictRaise: the verdict names what judgeAgainstBase raised only when it raised the exit
// from 0; an exit already 1 (here a CI run with no lockfile, which fails whatever else holds)
// keeps its own reason.
func TestVerdictRaise(t *testing.T) {
	both := raisedBy{removed: true, loosening: true}
	if got := verdictRaise(0, both); got != both {
		t.Errorf("from 0: %+v", got)
	}
	for _, pre := range []int{1, 2, 4} {
		if got := verdictRaise(pre, both); got != (raisedBy{}) {
			t.Errorf("from %d: %+v, want none", pre, got)
		}
	}
	// End to end: no lockfile in the base or HEAD, no --init, and a strict loosening. The exit is
	// already 1, so the verdict names the failing changes, never the loosening.
	strict := func(level string) gitEntry {
		return yamlOf("schemaVersion: 1\napprovers: [alice]\nci:\n  failOn: " + level + "\n")
	}
	code, stdout, stderr := runCICase(t, ciCase{
		base: map[string]gitEntry{"fastassert.yaml": strict("high")}, head: map[string]gitEntry{"fastassert.yaml": strict("critical")},
		run: []sf{{role: "viewer", tools: []any{tool("a", "")}}}, args: []string{"--ci", "--base", "BASE"}})
	if code != 1 || strings.Contains(firstLine(stdout), "loosening") || !strings.HasPrefix(stdout, "FAIL: fastassert.lock changed (") ||
		!strings.Contains(stdout, "\n  loosening needs approval") {
		t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// withoutFindings removes the findings block from text stdout (cli#109: a run of sections): from
// the first section that opens with a severity heading or a fold line through the section that
// holds the findings: line, with the blank line before it.
func withoutFindings(t *testing.T, s string) string {
	t.Helper()
	if !strings.Contains(s, "\nfindings: ") {
		return s
	}
	secs := strings.Split(strings.TrimSuffix(s, "\n"), "\n\n")
	first, last := -1, -1
	for i, sec := range secs {
		for _, h := range []string{"CRITICAL: ", "HIGH: ", "MEDIUM: ", "LOW: ", "INFO: ", "suppressed: ", "info: ", "--all prints ", "findings: "} {
			if first < 0 && strings.HasPrefix(sec, h) {
				first = i
			}
		}
		if strings.HasPrefix(sec, "findings: ") || strings.Contains(sec, "\nfindings: ") {
			last = i
		}
	}
	if first < 1 || last < first {
		t.Fatalf("no findings sections after a blank line:\n%s", s)
	}
	return strings.Join(append(secs[:first:first], secs[last+1:]...), "\n\n") + "\n"
}

// invariantFixtures are the fixtures of the stderr invariant, each a function that runs audit
// with extra args and returns the exit and both streams.
func invariantFixtures(t *testing.T) map[string]func(t *testing.T, args ...string) (int, string, string) {
	localRun := func(fix func(t *testing.T, dir string)) func(t *testing.T, args ...string) (int, string, string) {
		return func(t *testing.T, args ...string) (int, string, string) {
			dir := t.TempDir()
			fix(t, dir)
			return auditIn(t, dir, noEnv, args...)
		}
	}
	closed := sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": "object", "additionalProperties": false}}}}
	return map[string]func(t *testing.T, args ...string) (int, string, string){
		"changed with findings": localRun(changedFixture),
		"no findings": localRun(func(t *testing.T, dir string) {
			seedLock(t, dir, closed)
			newRun(t, dir, closed)
		}),
		"folded only": localRun(func(t *testing.T, dir string) {
			seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
			newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
		}),
		"refresh-needed with a non-failing block": localRun(func(t *testing.T, dir string) {
			writeConfig(t, dir, "schemaVersion: 1\nvolatileTools: [t]\n")
			seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), fetchTool(map[string]any{"type": "string"})}})
			newRun(t, dir, sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": []any{"object"}}},
				fetchTool(map[string]any{"type": "string"}), tool("t", "")}})
		}),
		"write-first": localRun(func(t *testing.T, dir string) {
			newRun(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}})
		}),
		"20 removed roles": func(t *testing.T, args ...string) (int, string, string) {
			c := manyRolesRemoved(t, 20)
			c.args = append(c.args, args...)
			return runCICase(t, c)
		},
	}
}

// TestAuditStderrInvariant (S1): without --all and with at most 20 removed roles, text stdout
// with its findings block removed is exactly the json and sarif stderr.
func TestAuditStderrInvariant(t *testing.T) {
	for name, fix := range invariantFixtures(t) {
		t.Run(name, func(t *testing.T) {
			textCode, textOut, _ := fix(t)
			want := withoutFindings(t, textOut)
			if want == "" || !strings.Contains(textOut, "fastassert.lock: ") {
				t.Fatalf("text: exit %d stdout %q", textCode, textOut)
			}
			for _, f := range docFormats {
				code, _, stderr := fix(t, "-f", f)
				if code != textCode || stderr != want {
					t.Errorf("%s: exit %d (text %d) stderr\n%s\nwant\n%s", f, code, textCode, stderr, want)
				}
			}
		})
	}
	// The documented differences, exactly.
	t.Run("21 removed roles", func(t *testing.T) {
		c := manyRolesRemoved(t, 21)
		_, textOut, _ := runCICase(t, c)
		c.args = append(c.args, "-f", "json")
		_, _, stderr := runCICase(t, c)
		for i := range 21 {
			reason := fmt.Sprintf("\n  role \"r%02d\" is in the base fastassert.lock and was removed\n", i)
			if !strings.Contains(textOut, reason) || strings.Contains(stderr, reason) {
				t.Errorf("r%02d: the reason is in text %v, in json stderr %v", i, strings.Contains(textOut, reason), strings.Contains(stderr, reason))
			}
		}
	})
	t.Run("--all with 25 failing changes", func(t *testing.T) {
		dir := t.TempDir()
		manyAdded(t, dir, 25)
		_, textOut, _ := auditIn(t, dir, noEnv, "--all")
		_, _, stderr := auditIn(t, dir, noEnv, "-f", "json", "--all")
		if n := strings.Count(textOut, "\n    added "); n != 25 || strings.Contains(textOut, " more changes") {
			t.Errorf("text --all: %d added lines\n%s", n, textOut)
		}
		if n := strings.Count(stderr, "\n    added "); n != 20 || !strings.Contains(stderr, "\n  and 5 more changes; --all lists them\n") {
			t.Errorf("json --all stderr: %d added lines\n%s", n, stderr)
		}
	})
}

// manyAdded seeds viewer with tool a and runs it with n more tools.
func manyAdded(t *testing.T, dir string, n int) {
	t.Helper()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	tools := []any{tool("a", "")}
	for i := range n {
		tools = append(tools, tool(fmt.Sprintf("t%02d", i), ""))
	}
	newRun(t, dir, sf{role: "viewer", tools: tools})
}

// TestAuditJSONAllStderr (item 21): --all is a text flag; with 21 or more failing changes a leak
// would lift the change cap on stderr.
func TestAuditJSONAllStderr(t *testing.T) {
	dir := t.TempDir()
	manyAdded(t, dir, 25)
	for _, f := range docFormats {
		_, _, plain := auditIn(t, dir, noEnv, "-f", f)
		_, _, all := auditIn(t, dir, noEnv, "-f", f, "--all")
		if all != plain || !strings.Contains(plain, " more changes; --all lists them\n") {
			t.Errorf("%s: --all stderr\n%s\nwant\n%s", f, all, plain)
		}
	}
}

// statusLine is the status line: the first line that starts "fastassert.lock: ".
func statusLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "fastassert.lock: ") {
			return l
		}
	}
	return ""
}

// TestAuditColorFullGateShape (cli#109 Tasks 3 and 4): a full CI run (two loosenings, one config
// change for information, a failing change, HIGH path-unbounded twice, MEDIUM
// progressive-discovery, LOW sensitive-path and an info fold), exact bytes with colour on, one
// blank line between sections (Task 4), and the colour-off output equal to it with every SGR pair
// removed.
func TestAuditColorFullGateShape(t *testing.T) {
	res := lock.GateResult{Exit: 1, Status: "changed", Named: []lock.NamedChange{{Index: 0}}}
	changes := []lock.Change{{Kind: "tool-changed", Role: "viewer", Key: "read_file", Fields: []string{"description"}}}
	cfgChanges := []config.Change{
		{Key: "ci.failOn", Old: "high", New: "critical", Loosens: true},
		{Key: "ignoreTools", Item: "exec", New: "exec", Loosens: true},
		{Key: "roles", Item: "admin", New: "admin"},
	}
	fs := []report.Finding{
		{ID: "MCP02.schema.path-unbounded", Message: "a path is unbounded", Fix: "pin the schema", Severity: rules.High,
			Location: report.Loc(10, "viewer/tools/read_file#/inputSchema/properties/path")},
		{ID: "MCP02.schema.path-unbounded", Message: "a path is unbounded", Fix: "pin the schema", Severity: rules.High,
			Location: report.Loc(20, "viewer/tools/write_file#/inputSchema/properties/path")},
		{ID: "SURFACE.progressive-discovery", Message: "tools load later", Fix: "list them", Severity: rules.Medium,
			Location: report.Loc(5, "viewer/tools/search")},
		{ID: "MCP03.poison.sensitive-path", Message: "names a sensitive path", Fix: "drop it", Severity: rules.Low,
			Location: report.Loc(30, "viewer/prompts/p")},
		{ID: "MCP02.schema.unconstrained-string", Message: "x", Fix: "y", Severity: rules.Info,
			Location: report.Loc(40, "viewer/tools/search#/inputSchema/properties/q")},
	}
	render := func(color bool) string {
		var b bytes.Buffer
		p := report.Printer{W: &b, Color: color, Spacer: &report.Spacer{}}
		printVerdict(p, res, changes, false, cfgChanges, nil, 1, 1, 2, rules.High, true, raisedBy{}, false, false)
		report.WriteTextTo(p, fs, rules.High, false)
		return b.String()
	}
	const want = "\x1b[1;31mFAIL\x1b[0m: fastassert.lock changed (1 failing change); 2 findings at or above high\n" +
		"fastassert.lock: changed\n" +
		"\n" +
		"\x1b[31mGATE.config-loosened high\x1b[0m: \"ci.failOn\" \"high\" -> \"critical\"\n" +
		"\x1b[31mGATE.config-loosened high\x1b[0m: \"ignoreTools\" \"exec\" \"\" -> \"exec\"\n" +
		"\n" +
		"\x1b[1mchanges\x1b[0m: 1 fail the gate\n" +
		"  viewer: 1 changed\n" +
		"    changed read_file: description\n" +
		"\n" +
		"\x1b[2mconfig info\x1b[0m: \"roles\" \"admin\" \"\" -> \"admin\"\n" +
		"\n" +
		"\x1b[31mHIGH\x1b[0m: 2 failing (failOn high)\n" +
		"  \x1b[1mMCP02.schema.path-unbounded\x1b[0m: a path is unbounded\n" +
		"    read_file › path  fastassert.lock:10\n" +
		"    write_file › path  fastassert.lock:20\n" +
		"    \x1b[32mfix:\x1b[0m pin the schema\n" +
		"\n" +
		"\x1b[33mMEDIUM\x1b[0m: 1, below failOn high\n" +
		"  \x1b[1mSURFACE.progressive-discovery\x1b[0m: tools load later\n" +
		"    search  fastassert.lock:5\n" +
		"    \x1b[32mfix:\x1b[0m list them\n" +
		"\n" +
		"\x1b[34mLOW\x1b[0m: 1, below failOn high\n" +
		"  \x1b[1mMCP03.poison.sensitive-path\x1b[0m: names a sensitive path\n" +
		"    prompt p  fastassert.lock:30\n" +
		"    \x1b[32mfix:\x1b[0m drop it\n" +
		"\n" +
		"\x1b[2minfo\x1b[0m: 1 hidden (MCP02.schema.unconstrained-string 1); --all shows them\n" +
		"--all prints the location to suppress\n" +
		"\x1b[1mfindings\x1b[0m: 5 (critical 0, high 2, medium 1, low 1, info 1), 0 suppressed, 2 at or above high\n"
	col := render(true)
	if col != want {
		t.Errorf("colour on:\n got %q\nwant %q", col, want)
	}
	plain := render(false)
	if stripped := ourSGR.ReplaceAllString(col, ""); stripped != plain || strings.Contains(plain, "\x1b") {
		t.Errorf("colour off is not colour on stripped:\n got %q\nwant %q", plain, stripped)
	}
}
