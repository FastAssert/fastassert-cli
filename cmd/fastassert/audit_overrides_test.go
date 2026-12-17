package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const ovPath = "MCP02.schema.path-unbounded"

// healthTool takes a route as health_check_path: path-unbounded HIGH today (the B22 limit).
func healthTool() map[string]any {
	return map[string]any{"name": "health_check", "inputSchema": map[string]any{"type": "object", "additionalProperties": false,
		"properties": map[string]any{"health_check_path": map[string]any{"type": "string"}}}}
}

func ovYAML(body string) string { return "schemaVersion: 1\noverrides:\n" + body }

// TestAuditOverridesLocal (cli#117, B25): a local audit applies the working tree's overrides.
func TestAuditOverridesLocal(t *testing.T) {
	for _, c := range []struct {
		name, cfg  string
		want       int
		has, lacks []string
		stderrHas  string
	}{
		{"none", "schemaVersion: 1\n", 1, []string{ovPath}, nil, ""},
		{"route words", ovYAML("  - rule: " + ovPath + "\n    params: { path: { remove: [path] } }\n    reason: route paths\n"), 0,
			[]string{"MCP02.schema.unconstrained-string"}, []string{ovPath + ":"}, ""},
		{"capped", ovYAML("  - {rule: " + ovPath + ", severity: medium, reason: routes}\n"), 0, []string{"\nMEDIUM: ", ovPath}, []string{"\nHIGH: "}, ""},
		{"off", ovYAML("  - {rule: " + ovPath + ", severity: off, reason: routes}\n"), 0, nil, []string{ovPath + ":"}, ""},
		{"unknown rule", ovYAML("  - {rule: MCP02.schema.renamed, severity: low, reason: r}\n"), 2, nil, nil, "overrides[0].rule"},
		{"cap not below the ceiling", ovYAML("  - {rule: MCP02.schema.url-unbounded, severity: medium, reason: r}\n"), 2, nil, nil, "overrides[0].severity"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, c.cfg)
			seedLock(t, dir, sf{role: "viewer", tools: []any{healthTool()}})
			newRun(t, dir, sf{role: "viewer", tools: []any{healthTool()}})
			code, stdout, stderr := auditIn(t, dir, noEnv, "--all")
			if code != c.want {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", code, c.want, stdout, stderr)
			}
			for _, s := range c.has {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout lacks %q: %q", s, stdout)
				}
			}
			for _, s := range c.lacks {
				if strings.Contains(stdout, s) {
					t.Errorf("stdout has %q: %q", s, stdout)
				}
			}
			if !strings.Contains(stderr, c.stderrHas) {
				t.Errorf("stderr lacks %q: %q", c.stderrHas, stderr)
			}
		})
	}
}

// TestAuditOverridesCI (cli#117, B25, D1): in CI the base's overrides apply, HEAD's are only
// compared, a stale HEAD exits 2, and a stale base is applied in part with notes on stderr.
func TestAuditOverridesCI(t *testing.T) {
	run := []sf{{role: "viewer", tools: []any{healthTool()}}}
	lockH := lockOf(t, "", run...)
	off := "  - {rule: " + ovPath + ", severity: off, reason: routes}\n"
	stale := "  - {rule: MCP02.schema.renamed, severity: low, reason: r}\n  - rule: " + ovPath +
		"\n    params: { path: { remove: [path, nope] } }\n    reason: routes\n"
	fixed := "  - rule: " + ovPath + "\n    params: { path: { remove: [path] } }\n    reason: routes\n"
	gate := []string{"--ci", "--base", "BASE"}
	for _, c := range []struct {
		name                   string
		base, head             string // fastassert.yaml bodies; "" for none
		args                   []string
		want                   int
		stdoutHas, stdoutLacks []string
		stderrHas              []string
		json                   bool
	}{
		{name: "HEAD adds an override", head: ovYAML(off), args: gate, want: 1,
			stdoutHas: []string{"GATE.config-loosened high: \"overrides\" \"" + ovPath + "\" \"none\" -> \"off\"", ovPath + ":"}},
		{name: "base override applies", base: ovYAML(off), head: ovYAML(off), args: gate, want: 0, stdoutLacks: []string{ovPath + ":"}},
		{name: "HEAD removes a cap-only override", base: ovYAML(off), args: gate, want: 0,
			stdoutHas: []string{"config info: \"overrides\" \"" + ovPath + "\" \"off\" -> \"none\""}, stdoutLacks: []string{"GATE.config-loosened"}},
		{name: "HEAD stale", head: ovYAML("  - {rule: MCP02.schema.renamed, severity: low, reason: r}\n"), args: gate, want: 2,
			stderrHas: []string{"unknown rule"}},
		{name: "base stale, HEAD fixed", base: "approvers: [alice]\n" + ovYAML(stale), head: "approvers: [alice]\n" + ovYAML(fixed), args: gate, want: 0,
			stdoutLacks: []string{"GATE.config-loosened", ovPath + ":"}, stderrHas: []string{"override skipped", "MCP02.schema.renamed", "nope"}},
		{name: "base skips a tightening part, HEAD drops it", base: "approvers: [alice]\n" + ovYAML("  - rule: "+ovPath+"\n    params: { path: { add: [file] } }\n    reason: stricter\n"),
			head: "schemaVersion: 1\napprovers: [alice]\n", args: gate, want: 1,
			stdoutHas: []string{ovPath + ":"}, stdoutLacks: []string{"GATE.config-loosened", "override:"},
			stderrHas: []string{"override skipped: " + ovPath + " params.path.add file (", "made the gate stricter"}},
		{name: "base stale, HEAD fixed, json", base: "approvers: [alice]\n" + ovYAML(stale), head: "approvers: [alice]\n" + ovYAML(fixed),
			args: append(append([]string{}, gate...), "--format", "json"), want: 0, stderrHas: []string{"override skipped"}, json: true},
		{name: "base stale, HEAD fixed, sarif", base: "approvers: [alice]\n" + ovYAML(stale), head: "approvers: [alice]\n" + ovYAML(fixed),
			args: append(append([]string{}, gate...), "--format", "sarif"), want: 0, stderrHas: []string{"override skipped"}, json: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := func(cfg string) map[string]gitEntry {
				m := map[string]gitEntry{"fastassert.lock": lockH}
				if cfg != "" {
					m["fastassert.yaml"] = yamlOf(cfg)
				}
				return m
			}
			code, stdout, stderr := runCICase(t, ciCase{name: c.name, base: tree(c.base), head: tree(c.head), run: run, args: c.args})
			if code != c.want {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", code, c.want, stdout, stderr)
			}
			for _, s := range c.stdoutHas {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout lacks %q: %q", s, stdout)
				}
			}
			for _, s := range c.stdoutLacks {
				if strings.Contains(stdout, s) {
					t.Errorf("stdout has %q: %q", s, stdout)
				}
			}
			for _, s := range c.stderrHas {
				if !strings.Contains(stderr, s) {
					t.Errorf("stderr lacks %q: %q", s, stderr)
				}
			}
			if c.json && !json.Valid([]byte(stdout)) {
				t.Errorf("stdout is not one JSON document: %q", stdout)
			}
		})
	}
}

const (
	ovURL   = "MCP02.schema.url-unbounded"
	ovRoles = "MCP02.roles.destructive-visible-low"
)

// overridesFixture is one viewer run with a path-unbounded and a url-unbounded finding, and one
// override of each kind: a cap, off, and params only on a rule that finds nothing here (cli#117).
func overridesFixture(t *testing.T, dir string) {
	t.Helper()
	fetch := map[string]any{"name": "fetch", "inputSchema": map[string]any{"type": "object", "additionalProperties": false,
		"properties": map[string]any{"source_url": map[string]any{"type": "string"}}}}
	writeConfig(t, dir, ovYAML("  - {rule: "+ovPath+", severity: medium, reason: health checks take a route}\n"+
		"  - {rule: "+ovURL+", severity: off, reason: fetch is sandboxed}\n"+
		"  - rule: "+ovRoles+"\n    params: { names: { add: [archive] } }\n    reason: archive deletes\n"))
	seedLock(t, dir, sf{role: "viewer", tools: []any{healthTool(), fetch}})
	newRun(t, dir, sf{role: "viewer", tools: []any{healthTool(), fetch}})
}

// TestAuditOverridesText (B19, B25): one header line per override, and [overridden] on the
// location line of an overridden finding.
func TestAuditOverridesText(t *testing.T) {
	dir := t.TempDir()
	overridesFixture(t, dir)
	code, stdout, _ := auditIn(t, dir, noEnv)
	for _, s := range []string{
		"\noverride: " + ovPath + " severity medium (\"health checks take a route\")\n",
		"\noverride: " + ovURL + " severity off (\"fetch is sandboxed\")\n",
		"\noverride: " + ovRoles + " params.names +archive (\"archive deletes\")\n",
		"  [overridden]",
	} {
		if !strings.Contains(stdout, s) {
			t.Errorf("stdout lacks %q: %q", s, stdout)
		}
	}
	if code != 0 || strings.Contains(stdout, ovURL+":") {
		t.Errorf("exit %d stdout %q, want 0 and no url finding", code, stdout)
	}
}

// TestAuditOverridesDoc: JSON lists the overrides under rules and marks overridden findings;
// SARIF carries them as ruleConfigurationOverrides whose descriptors all resolve in driver.rules.
func TestAuditOverridesDoc(t *testing.T) {
	dir := t.TempDir()
	overridesFixture(t, dir)
	_, stdout, stderr := auditIn(t, dir, noEnv, "--format", "json")
	m := oneDoc(t, "json", stdout)
	want := []any{
		map[string]any{"rule": ovPath, "severity": "medium", "reason": "health checks take a route"},
		map[string]any{"rule": ovURL, "severity": "off", "reason": "fetch is sandboxed"},
		map[string]any{"rule": ovRoles, "params": map[string]any{"names": map[string]any{"add": []any{"archive"}}}, "reason": "archive deletes"},
	}
	if got := at(m, "rules", "overrides"); !reflect.DeepEqual(got, want) {
		t.Errorf("rules.overrides = %v\nwant %v", got, want)
	}
	marked := 0
	for _, f := range at(m, "findings").([]any) {
		f := f.(map[string]any)
		ov, has := f["overridden"]
		switch {
		case f["id"] == ovURL:
			t.Errorf("an off rule's finding is listed: %v", f)
		case f["id"] == ovPath:
			marked++
			if ov != true || f["severity"] != "medium" {
				t.Errorf("capped finding = %v", f)
			}
		case has:
			t.Errorf("finding of a rule with no override carries overridden: %v", f)
		}
	}
	if marked != 1 || !strings.Contains(stderr, "\noverride: "+ovPath+" severity medium") {
		t.Errorf("%d capped findings; stderr %q", marked, stderr)
	}

	dir = t.TempDir()
	overridesFixture(t, dir)
	_, stdout, _ = auditIn(t, dir, noEnv, "--format", "sarif")
	m = oneDoc(t, "sarif", stdout)
	wantCfg := []any{
		map[string]any{"descriptor": map[string]any{"id": ovPath}, "configuration": map[string]any{"level": "warning"},
			"properties": map[string]any{"reason": "health checks take a route", "severity": "medium"}},
		map[string]any{"descriptor": map[string]any{"id": ovURL}, "configuration": map[string]any{"enabled": false},
			"properties": map[string]any{"reason": "fetch is sandboxed", "severity": "off"}},
		map[string]any{"descriptor": map[string]any{"id": ovRoles},
			"configuration": map[string]any{"parameters": map[string]any{"names": map[string]any{"add": []any{"archive"}}}},
			"properties":    map[string]any{"reason": "archive deletes"}},
	}
	if got := at(m, "runs", 0, "invocations", 0, "ruleConfigurationOverrides"); !reflect.DeepEqual(got, wantCfg) {
		t.Errorf("ruleConfigurationOverrides = %v\nwant %v", got, wantCfg)
	}
	ids := map[string]bool{}
	for _, r := range at(m, "runs", 0, "tool", "driver", "rules").([]any) {
		ids[at(r, "id").(string)] = at(r, "shortDescription", "text") != ""
	}
	for _, id := range []string{ovPath, ovURL, ovRoles} {
		if !ids[id] {
			t.Errorf("driver.rules lacks a described %s: %v", id, ids)
		}
	}
}

// TestAuditOverridesNotWhenRulesSkipped: the CI helper's call without --base runs no rules, so
// it reports no overrides either.
func TestAuditOverridesNotWhenRulesSkipped(t *testing.T) {
	dir := t.TempDir()
	overridesFixture(t, dir)
	ci := envOf(map[string]string{"CI": "true"})
	_, stdout, _ := auditIn(t, dir, ci, "--role", "viewer")
	if strings.Contains(stdout, "override") {
		t.Errorf("text: %q", stdout)
	}
	_, stdout, _ = auditIn(t, dir, ci, "--role", "viewer", "--format", "json")
	if m := oneDoc(t, "json", stdout); at(m, "rules", "overrides") != nil || strings.Contains(stdout, "overridden") {
		t.Errorf("json: %s", stdout)
	}
}

// lowTok is a GitHub token in the lower case a sensitive-path word allows.
var lowTok = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"

// TestAuditOverrideWordsRedactedAndQuoted: a word is redacted in every format (SECURITY.md:
// redaction covers every report), and a word that could read as the line's own punctuation is
// quoted in the text header.
func TestAuditOverrideWordsRedactedAndQuoted(t *testing.T) {
	for _, format := range []string{"text", "json", "sarif"} {
		dir := t.TempDir()
		writeConfig(t, dir, ovYAML("  - rule: MCP03.poison.sensitive-path\n    params: { paths: { add: [\"/"+lowTok+"\", \"/a),b\"] } }\n    reason: r\n"))
		seedLock(t, dir, sf{role: "viewer", tools: []any{healthTool()}})
		newRun(t, dir, sf{role: "viewer", tools: []any{healthTool()}})
		_, stdout, stderr := auditIn(t, dir, noEnv, "--format", format)
		if strings.Contains(stdout+stderr, lowTok) {
			t.Errorf("%s: the token is printed:\nstdout %q\nstderr %q", format, stdout, stderr)
		}
		header := stdout
		if format != "text" {
			header = stderr
		}
		if want := "override: MCP03.poison.sensitive-path params.paths +/<redacted:github-token> +\"/a),b\" (\"r\")\n"; !strings.Contains(header, want) {
			t.Errorf("%s: header lacks %q: %q", format, want, header)
		}
	}
}

// TestAuditOverrideReasonOneLine (finding 5): a block-scalar reason prints on
// the header line with its line breaks and tabs as single spaces, not as "?"; no line of the
// output starts with a workflow command, and Quote's "##[" escape still applies.
func TestAuditOverrideReasonOneLine(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, ovYAML("  - rule: "+ovPath+"\n    severity: medium\n    reason: |\n      route paths,\n      ::warning::x\t##[group]\n"))
	seedLock(t, dir, sf{role: "viewer", tools: []any{healthTool()}})
	newRun(t, dir, sf{role: "viewer", tools: []any{healthTool()}})
	_, stdout, _ := auditIn(t, dir, noEnv)
	if want := "override: " + ovPath + " severity medium (\"route paths, ::warning::x ##\\u005bgroup]\")\n"; !strings.Contains(stdout, want) {
		t.Errorf("header lacks %q:\n%s", want, stdout)
	}
	for _, l := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(l, "::") || strings.HasPrefix(l, "##") {
			t.Errorf("line starts a workflow command: %q", l)
		}
	}
}
