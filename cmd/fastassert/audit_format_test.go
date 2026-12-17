package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

var docFormats = []string{"json", "sarif"}

// tempName matches what differs between two runs of one failure: temp file suffixes and the
// test's temp directories, with or without the /NNN of one TempDir (the text run sits in the
// parent subtest, cli#80).
var tempName = regexp.MustCompile(`tmp-[0-9a-f]+|/[^ "]*/Test[^/ "]*(/[0-9]+)?`)

func sameStderr(a, b string) bool {
	return tempName.ReplaceAllString(a, "T") == tempName.ReplaceAllString(b, "T")
}

// hasLine reports whether line is one of s's lines.
func hasLine(s, line string) bool { return strings.Contains("\n"+s, "\n"+line+"\n") }

// oneDoc checks that stdout is one line ending in a newline and decodes it.
func oneDoc(t *testing.T, format, stdout string) map[string]any {
	t.Helper()
	if strings.Count(stdout, "\n") != 1 || !strings.HasSuffix(stdout, "\n") {
		t.Fatalf("%s: stdout is not one line: %q", format, stdout)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(stdout), &m); err != nil {
		t.Fatalf("%s: stdout does not decode: %v\n%s", format, err, stdout)
	}
	if format == "sarif" && m["version"] != "2.1.0" {
		t.Fatalf("sarif version = %v", m["version"])
	}
	if format == "json" && m["schemaVersion"] != 1.0 {
		t.Fatalf("json schemaVersion = %v", m["schemaVersion"])
	}
	return m
}

// at walks m by keys and array indexes.
func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			a, _ := v.([]any)
			if k >= len(a) {
				return nil
			}
			v = a[k]
		}
	}
	return v
}

// allStrings collects every string and key in v.
func allStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			allStrings(e, out)
		}
	case map[string]any:
		for k, e := range x {
			*out = append(*out, k)
			allStrings(e, out)
		}
	}
}

func changedFixture(t *testing.T, dir string) {
	t.Helper()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), readFileTool(map[string]any{"type": "string"})}})
}

func TestAuditFormatFlag(t *testing.T) {
	for _, args := range [][]string{{"--format", "yaml"}, {"-f", "yaml"}, {"--format=yaml"}} {
		code, stdout, stderr := auditIn(t, t.TempDir(), noEnv, args...)
		if code != 2 || stdout != "" || stderr != "error: --format \"yaml\" is not one of text, json, sarif\nhint: run fastassert audit --help\n" {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, stdout, stderr)
		}
	}
	code, stdout, _ := auditIn(t, t.TempDir(), noEnv, "--help")
	// cli#105: the help lists the format values and says --all and --color are for text only.
	if code != 0 || !strings.Contains(stdout, "\n  -f, --format <format>  the output format: text, json or sarif (default \"text\")\n") ||
		!strings.Contains(stdout, "\n  --all                  text format: ") ||
		!strings.Contains(stdout, "\n  --color <mode>         the mode of colour in the text format and messages:\n") {
		t.Errorf("--help: exit %d stdout %q", code, stdout)
	}
}

// A changed surface with findings: one document on stdout whose exit is the exit code; what text
// prints, less its findings block, goes to stderr instead (cli#102 S1).
func TestAuditFormatChanged(t *testing.T) {
	text := t.TempDir()
	changedFixture(t, text)
	textCode, textOut, _ := auditIn(t, text, noEnv)
	if textCode != 1 {
		t.Fatalf("text: exit %d", textCode)
	}
	for _, f := range docFormats {
		for _, flagForm := range [][]string{{"--format", f}, {"-f", f}} {
			dir := t.TempDir()
			changedFixture(t, dir)
			code, stdout, stderr := auditIn(t, dir, noEnv, flagForm...)
			if code != 1 || statusLine(stderr) != "fastassert.lock: changed" || stderr != withoutFindings(t, textOut) {
				t.Errorf("%v: exit %d stderr %q, want 1 and text's stdout less its findings block %q", flagForm, code, stderr, textOut)
			}
			m := oneDoc(t, f, stdout)
			if f == "json" {
				if at(m, "summary", "exit") != 1.0 || at(m, "surface", "status") != "changed" || at(m, "summary", "high") != 1.0 ||
					at(m, "surface", "changes", 0, "fails") != true {
					t.Errorf("json = %s", stdout)
				}
				continue
			}
			levels := map[string]string{}
			for _, r := range at(m, "runs", 0, "results").([]any) {
				levels[at(r, "ruleId").(string)] = at(r, "level").(string)
			}
			if levels["SURFACE.tool-added"] != "error" || levels["MCP02.schema.path-unbounded"] != "error" {
				t.Errorf("sarif levels = %v", levels)
			}
		}
	}
}

// Text output is unchanged by the flag: no flag and --format text match the goldens captured
// before --format existed.
func TestAuditFormatTextUnchanged(t *testing.T) {
	fixtures := map[string]func(t *testing.T, dir string){
		"changed": changedFixture,
		"write-first": func(t *testing.T, dir string) {
			newRun(t, dir, sf{role: "viewer", tools: []any{readFileTool(map[string]any{"type": "string"})}})
		},
		"full":      fullFixture,
		"full-all":  fullFixture,
		"overrides": overridesFixture,
	}
	for name, fix := range fixtures {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("testdata", "audit-text", name+".txt")
			for i, args := range [][]string{nil, {"--format", "text"}} {
				dir := t.TempDir()
				fix(t, dir)
				if name == "full-all" {
					args = append(args, "--all")
				}
				_, stdout, _ := auditIn(t, dir, noEnv, args...)
				if i == 0 && *updateGolden {
					if err := os.WriteFile(path, []byte(stdout), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if want := readFile(t, path); stdout != want {
					t.Errorf("%v: stdout differs from %s\ngot:\n%s", args, path, stdout)
				}
			}
		})
	}
}

// fullFixture is the plan's example run (cli#102), with neutral names: role viewer; get_page's
// description, read_file's inputSchema and annotations and save_page's inputSchema changed,
// list_tags added, export_csv removed; path-unbounded HIGH on read_file.path and
// write_file.target_path, and on save_page.attachment_path, suppressed by the config; url-unbounded
// MEDIUM on get_page.source_url; five additional-properties INFO. The clock is pinned so the
// suppression is live.
func fullFixture(t *testing.T, dir string) {
	t.Helper()
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }
	writeConfig(t, dir, "schemaVersion: 1\nsuppressions:\n  - rule: MCP02.schema.path-unbounded\n"+
		"    location: viewer/save_page#/inputSchema/properties/attachment_path\n    reason: attachments are written under the page store\n    expires: 2026-12-31\n")
	str := func(kv ...string) map[string]any {
		m := map[string]any{"type": "string"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	enum := map[string]any{"type": "string", "enum": []any{"utf-8", "latin-1"}}
	open := func(name, desc string, props map[string]any, extra map[string]any) map[string]any {
		m := map[string]any{"name": name, "inputSchema": map[string]any{"type": "object", "properties": props}}
		if desc != "" {
			m["description"] = desc
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	ping := map[string]any{"name": "ping", "inputSchema": map[string]any{"type": "object", "additionalProperties": false}}
	writeFile := open("write_file", "", map[string]any{"target_path": str("pattern", `^[a-z]+\\.txt$`)}, nil)
	seedLock(t, dir, sf{role: "viewer", tools: []any{
		open("export_csv", "", map[string]any{"table": enum}, nil),
		open("get_page", "Gets a page", map[string]any{"source_url": str("pattern", "^https://")}, nil),
		open("read_file", "", map[string]any{"path": str()}, nil),
		open("save_page", "", map[string]any{"encoding": enum}, nil),
		writeFile, ping,
	}})
	newRun(t, dir, sf{role: "viewer", tools: []any{
		open("get_page", "Gets a page by its address", map[string]any{"source_url": str("pattern", "^https://")}, nil),
		open("read_file", "", map[string]any{"path": str(), "encoding": enum}, map[string]any{"annotations": map[string]any{"readOnlyHint": true}}),
		open("save_page", "", map[string]any{"encoding": enum, "attachment_path": str("pattern", `^[a-z]+\\.txt$`)}, nil),
		open("list_tags", "", map[string]any{"prefix": enum}, nil),
		writeFile, ping,
	}})
}

// Before a verdict there is no document: stdout is empty, and the exit and stderr are those of
// the text format.
func TestAuditFormatNoVerdict(t *testing.T) {
	rows := map[string]func(t *testing.T, dir string){
		"no surface files": func(t *testing.T, dir string) {},
		"write-first refused: a token as a tool name": func(t *testing.T, dir string) {
			newRun(t, dir, sf{role: "viewer", tools: []any{tool(ghToken, "")}})
		},
		"write-first in a read-only directory": func(t *testing.T, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("root ignores directory permissions")
			}
			newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
			if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a read-only test temp dir
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: restore the test temp dir
		},
	}
	wantExit := map[string]int{"no surface files": 2, "write-first refused: a token as a tool name": 4, "write-first in a read-only directory": 3}
	for name, fix := range rows {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			fix(t, dir)
			textCode, textOut, textErr := auditIn(t, dir, noEnv)
			if textCode != wantExit[name] || textOut != "" || textErr == "" {
				t.Fatalf("text: exit %d stdout %q stderr %q", textCode, textOut, textErr)
			}
			for _, f := range docFormats {
				code, stdout, stderr := auditIn(t, dir, noEnv, "-f", f)
				if code != textCode || stdout != "" || !sameStderr(stderr, textErr) {
					t.Errorf("%s: exit %d stdout %q stderr %q, want %d, no stdout, stderr %q", f, code, stdout, stderr, textCode, textErr)
				}
			}
			noLock(t, dir)
		})
	}
}

// Every CI scenario: with a verdict, one document carrying its status and exit (also exit 2
// and 4, Q1-A, with no results, A4); without one, no stdout and the same stderr as text.
func TestAuditFormatCIScenarios(t *testing.T) {
	for _, c := range ciCases(t) {
		t.Run(c.name, func(t *testing.T) {
			var textErr string // read only when there is no verdict; one text run per scenario (cli#80)
			if c.status == "" {
				_, _, textErr = runCICase(t, c)
			}
			for _, f := range docFormats {
				t.Run(f, func(t *testing.T) {
					fc := c
					fc.args = append(append([]string{}, c.args...), "--format", f)
					code, stdout, stderr := runCICase(t, fc)
					if code != c.want {
						t.Fatalf("exit %d, want %d; stderr %q", code, c.want, stderr)
					}
					if c.status == "" {
						if stdout != "" || !sameStderr(stderr, textErr) {
							t.Errorf("no verdict: stdout %q stderr %q, want none and %q", stdout, stderr, textErr)
						}
						return
					}
					if !hasLine(stderr, "fastassert.lock: "+c.status) {
						t.Errorf("stderr %q, want the status line", stderr)
					}
					m := oneDoc(t, f, stdout)
					if f == "json" {
						if at(m, "surface", "status") != c.status || at(m, "summary", "exit") != float64(code) {
							t.Errorf("status %v exit %v, want %s %d", at(m, "surface", "status"), at(m, "summary", "exit"), c.status, code)
						}
						if code >= 2 && (len(at(m, "findings").([]any)) != 0 || len(at(m, "surface", "changes").([]any)) != 0) {
							t.Errorf("a refused run reports results: %s", stdout)
						}
						return
					}
					results, _ := at(m, "runs", 0, "results").([]any)
					if code >= 2 && len(results) != 0 {
						t.Errorf("a refused run reports results: %s", stdout)
					}
					// A failed gate never looks clean on code scanning (cli#80).
					if at(m, "runs", 0, "invocations", 0, "exitCode") != float64(code) || code == 1 && len(results) == 0 {
						t.Errorf("exit %d: invocations %v, %d results", code, at(m, "runs", 0, "invocations"), len(results))
					}
				})
			}
		})
	}
}

// A gate failure no failing change carries is one GATE.verdict error in SARIF: a view removed
// from the base lockfile, or a removed role under --surface-only, where the reason line is in the
// run log. A removed role under the rules is carried by its role-removed finding instead, whose
// reason line is dropped. The reason never prints a token raw (cli#80).
func TestAuditFormatGateVerdict(t *testing.T) {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	adminB := sf{role: "admin", tools: []any{tool("b", "")}}
	tok := "gh" + "p_" + strings.Repeat("Q9z", 12)
	placeholder := strings.Repeat("z", len(tok)) // sorts after "default", as the token does: the lockfile stays in order
	tokenView := lockOf(t, "", viewerA, sf{role: "viewer", view: placeholder, tools: []any{tool("x", "")}})
	if !strings.Contains(tokenView.content, placeholder) {
		t.Fatal("placeholder missing from the lockfile")
	}
	tokenView.content = strings.ReplaceAll(tokenView.content, placeholder, tok)
	gate := []string{"--ci", "--base", "BASE"}
	for _, c := range []struct {
		name     string
		base     gitEntry
		args     []string
		reason   string // a stderr line, also in the JSON reasons; "" none
		verdicts int
		finding  string // a ruleId that must be an error result
	}{
		{"view removed", lockOf(t, "", viewerA, sf{role: "viewer", view: "extra", tools: []any{tool("x", "")}}), gate,
			`view "extra" of role "viewer" is in the base fastassert.lock and was removed`, 1, ""},
		{"role removed", lockOf(t, twoRoles, viewerA, adminB), gate, "", 0, "MCP02.roles.role-removed"},
		{"role removed, surface-only", lockOf(t, twoRoles, viewerA, adminB), append(slices.Clone(gate), "--surface-only"),
			`role "admin" is in the base fastassert.lock and was removed`, 1, ""},
		{"token view removed", tokenView, gate, "", 1, ""},
	} {
		for _, f := range docFormats {
			t.Run(c.name+"/"+f, func(t *testing.T) {
				code, stdout, stderr := runCICase(t, ciCase{
					base: map[string]gitEntry{"fastassert.lock": c.base},
					head: map[string]gitEntry{"fastassert.lock": lockOf(t, "", viewerA)},
					run:  []sf{viewerA}, args: append(slices.Clone(c.args), "-f", f),
				})
				if code != 1 {
					t.Fatalf("exit %d, want 1; stderr %q", code, stderr)
				}
				if strings.Contains(stdout, tok) || strings.Contains(stderr, tok) {
					t.Errorf("the token printed raw: stdout %q stderr %q", stdout, stderr)
				}
				if c.verdicts > 0 && !strings.Contains(stderr, " is in the base fastassert.lock and was removed\n") {
					t.Errorf("stderr %q has no removal reason for GATE.verdict to point at", stderr)
				}
				if c.reason != "" && !hasLine(stderr, "  "+c.reason) {
					t.Errorf("stderr %q lacks the reason %q", stderr, c.reason)
				}
				m := oneDoc(t, f, stdout)
				if f == "json" {
					reasons, _ := at(m, "surface", "reasons").([]any)
					if c.reason != "" && !slices.Contains(reasons, any(c.reason)) {
						t.Errorf("json reasons = %v, want %q", reasons, c.reason)
					}
					return
				}
				n, found := 0, c.finding == ""
				results, _ := at(m, "runs", 0, "results").([]any)
				for i := range results {
					id, level := at(m, "runs", 0, "results", i, "ruleId"), at(m, "runs", 0, "results", i, "level")
					if id == "GATE.verdict" {
						n++
						if level != "error" {
							t.Errorf("GATE.verdict level = %v", level)
						}
					}
					if id == c.finding && level == "error" {
						found = true
					}
				}
				if n != c.verdicts || !found {
					t.Errorf("GATE.verdict results = %d, want %d; %s error found %v: %s", n, c.verdicts, c.finding, found, stdout)
				}
			})
		}
	}
}

func TestAuditFormatWriteFirst(t *testing.T) {
	fix := func(dir string) { newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}}) }
	text := t.TempDir()
	fix(text)
	_, textOut, _ := auditIn(t, text, noEnv)
	for _, f := range docFormats {
		dir := t.TempDir()
		fix(dir)
		code, stdout, stderr := auditIn(t, dir, noEnv, "-f", f)
		if code != 0 || statusLine(stderr) != "fastassert.lock: write-first" || stderr != withoutFindings(t, textOut) || !strings.Contains(stderr, "\nrole-added 1\n") {
			t.Errorf("%s: exit %d stderr %q, want the verdict and write summary of %q", f, code, stderr, textOut)
		}
		if _, err := os.Stat(lockPath(dir)); err != nil {
			t.Errorf("%s: no lockfile written: %v", f, err)
		}
		m := oneDoc(t, f, stdout)
		if f == "json" {
			if at(m, "surface", "status") != "write-first" || at(m, "surface", "changes", 0, "kind") != "role-added" ||
				at(m, "surface", "changes", 0, "lockLine") != nil || len(at(m, "surface", "reasons").([]any)) != 0 {
				t.Errorf("json = %s", stdout)
			}
		}
	}
}

// A token in a tool name (old, in the lockfile; new, in the run) and in property names never
// reaches either stream, raw or decoded (F1).
func TestAuditFormatRedactsIdentity(t *testing.T) {
	tok2 := "gh" + "p_" + strings.Repeat("Q9z", 12)
	placeholder := strings.Repeat("Z", len(tok2))
	run := sf{role: "viewer", tools: []any{map[string]any{"name": "new_" + ghToken, "inputSchema": map[string]any{
		"type": "object", "properties": map[string]any{"/" + ghToken: map[string]any{"type": "string"}, "%2F" + ghToken: map[string]any{"type": "string"}},
	}}}}
	for _, f := range docFormats {
		dir := t.TempDir()
		seedLock(t, dir, sf{role: "viewer", tools: []any{tool("old_"+placeholder, "")}})
		raw := readFile(t, lockPath(dir))
		if !strings.Contains(raw, placeholder) {
			t.Fatal("placeholder missing from the lockfile")
		}
		if err := os.WriteFile(lockPath(dir), []byte(strings.ReplaceAll(raw, placeholder, tok2)), 0o600); err != nil {
			t.Fatal(err)
		}
		newRun(t, dir, run)
		code, stdout, stderr := auditIn(t, dir, noEnv, "-f", f)
		if code != 1 || stdout == "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", f, code, stdout, stderr)
		}
		var all []string
		allStrings(oneDoc(t, f, stdout), &all)
		for _, s := range append(all, stdout, stderr) {
			if strings.Contains(s, tok2) || strings.Contains(s, ghToken) {
				t.Errorf("%s: a token in %q", f, s)
			}
		}
	}
}

func TestAuditFormatRulesNotRun(t *testing.T) {
	var helper ciCase
	for _, c := range ciCases(t) {
		if c.name == "13 CI helper flow without --base" {
			helper = c
		}
	}
	helper.args = append(append([]string{}, helper.args...), "-f", "json")
	_, stdout, _ := runCICase(t, helper)
	m := oneDoc(t, "json", stdout)
	if at(m, "rules", "ran") != false || at(m, "rules", "reason") != msgRulesNotRun || len(at(m, "findings").([]any)) != 0 {
		t.Errorf("rules = %v findings = %v", at(m, "rules"), at(m, "findings"))
	}

	// --surface-only says so, locally too, and failOn comes from the config though no rule ran (A9).
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nci:\n  failOn: critical\n")
	changedFixture(t, dir)
	_, stdout, _ = auditIn(t, dir, noEnv, "--surface-only", "-f", "json")
	m = oneDoc(t, "json", stdout)
	if at(m, "rules", "ran") != false || at(m, "rules", "reason") != msgRulesSurfaceOnly || at(m, "rules", "failOn") != "critical" {
		t.Errorf("rules = %v", at(m, "rules"))
	}
}

// With --all, a removed role prints once, as its finding, even past the per-rule cap; without
// it the cap still prints every reason line (A10).
func TestAuditRemovedRolesAll(t *testing.T) {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	roles := []string{"viewer"}
	files := []sf{viewerA}
	for i := 1; i <= 21; i++ {
		r := fmt.Sprintf("r%02d", i)
		roles = append(roles, r)
		files = append(files, sf{role: r, tools: []any{tool("t", "")}})
	}
	base := lockOf(t, "schemaVersion: 1\nroles: ["+strings.Join(roles, ", ")+"]\n", files...)
	c := ciCase{name: "21 removed", base: map[string]gitEntry{"fastassert.lock": base},
		head: map[string]gitEntry{"fastassert.lock": lockOf(t, "", viewerA)}, run: []sf{viewerA}}
	for _, all := range []bool{true, false} {
		c.args = []string{"--ci", "--base", "BASE"}
		if all {
			c.args = append(c.args, "--all")
		}
		code, stdout, stderr := runCICase(t, c)
		if code != 1 {
			t.Fatalf("all=%v: exit %d stderr %q", all, code, stderr)
		}
		for _, r := range roles[1:] {
			reason := strings.Count(stdout, fmt.Sprintf("role %q is in the base fastassert.lock and was removed", r))
			finding := strings.Count(stdout, "\n    "+r+"  fastassert.lock:")
			if all && (reason != 0 || finding != 1) || !all && reason != 1 {
				t.Errorf("all=%v %s: %d reason lines, %d findings\n%s", all, r, reason, finding, stdout)
			}
		}
	}
}

func TestAuditFormatLarge(t *testing.T) {
	if testing.Short() {
		t.Skip("5,000 tools")
	}
	var tools []any
	for i := range 5000 {
		tl := readFileTool(map[string]any{"type": "string"})
		tl["name"] = fmt.Sprintf("read_%04d", i)
		tools = append(tools, tl)
	}
	for _, f := range docFormats {
		dir := t.TempDir()
		seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
		newRun(t, dir, sf{role: "viewer", tools: tools})
		code, stdout, _ := auditIn(t, dir, noEnv, "-f", f)
		m := oneDoc(t, f, stdout)
		if code != 1 || (f == "json" && len(at(m, "findings").([]any)) < 5000) {
			t.Errorf("%s: exit %d", f, code)
		}
	}
}

// TestAuditRedactsEscapedKeys: a token after %3D, ~00 or ~01 in an entry key or a property name
// is a token in the raw key (Holds refuses it), so it must stay redacted after the key is
// escaped into a finding location (% → %25, ~ → ~0), in text, JSON and SARIF (security review
// of cli#72). Each hostile key must still produce a finding, or the test proves nothing.
func TestAuditRedactsEscapedKeys(t *testing.T) {
	tok := "gh" + "p_" + strings.Repeat("Q8y", 12)
	str := map[string]any{"type": "string"}
	run := sf{role: "viewer",
		tools: []any{
			map[string]any{"name": "a", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{
				"x%3D" + tok: str, "x~00" + tok: str, "x~01" + tok: str,
			}}},
		},
		evidence: []surface.Evidence{{RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "t%3D" + tok,
			Digest: "sha256:" + strings.Repeat("0", 64)}},
		prompts:   []any{map[string]any{"name": "get%3D" + tok, "description": "reads ~/.ssh/id_rsa"}},
		resources: []any{map[string]any{"uri": "https://e.test/r%3D" + tok, "name": "r", "description": "reads ~/.ssh/id_rsa"}},
	}
	for _, f := range append([]string{"text"}, docFormats...) {
		dir := t.TempDir()
		seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
		newRun(t, dir, run)
		code, stdout, stderr := auditIn(t, dir, noEnv, "-f", f, "--all")
		if code != 1 || stdout == "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", f, code, stdout, stderr)
		}
		if strings.Contains(stdout, tok) || strings.Contains(stderr, tok) {
			t.Errorf("%s: the token is printed:\n%s\n%s", f, stdout, stderr)
		}
		// Six hostile keys (the property x%3D is not %-escaped: escToken leaves %), each with at least one finding located on it (in decoded strings:
		// json.Marshal escapes < and >).
		seen := stdout
		if f != "text" {
			var all []string
			allStrings(oneDoc(t, f, stdout), &all)
			seen = strings.Join(all, "\n")
		}
		for _, at := range []string{"x%3D<redacted:github-token>", "x~000<redacted:github-token>", "x~001<redacted:github-token>",
			"t%253D<redacted:github-token>", "get%253D<redacted:github-token>", "r%253D<redacted:github-token>"} {
			if !strings.Contains(seen, at) {
				t.Errorf("%s: no finding located at %q:\n%s", f, at, stdout)
			}
		}
	}
}
