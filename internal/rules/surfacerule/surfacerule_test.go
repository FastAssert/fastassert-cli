package surfacerule

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const pdID = "SURFACE.progressive-discovery"

func pack(t *testing.T) rules.Pack {
	t.Helper()
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func file(role, view string, tools ...string) *surface.File {
	f := &surface.File{Role: role, View: view}
	for _, n := range tools {
		f.Tools = append(f.Tools, map[string]any{"name": n, "inputSchema": map[string]any{"type": "object"}})
	}
	return f
}

func run(files ...*surface.File) *surface.Set {
	return &surface.Set{Method: surface.MethodTest, Files: files}
}

func pointers(fs []report.Finding, id string) []string {
	var out []string
	for _, f := range fs {
		if f.ID == id {
			out = append(out, f.Location.Pointer)
		}
	}
	slices.Sort(out)
	return out
}

func check(t *testing.T, in rules.Input) []report.Finding {
	t.Helper()
	fs, err := Check(in, pack(t))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestNameMatching(t *testing.T) {
	cases := map[string]bool{
		"search_tools": true, "enable_toolset": true, "list_toolsets": true, "load_": true, "load_x": true,
		// Search_Tools flipped false -> true on purpose (cli#59): name words are case- and
		// separator-insensitive; the exact names and prefixes stay case-sensitive.
		"Search_Tools": true, "search_tools_v2": false, "reload_x": false, "LOAD_x": false, "read_file": false,

		// The real server's four meta-tools.
		"search_capabilities": true, "get_capability_schema": true, "list_all_capabilities": true, "call_capability": true,
		// Dispatch.
		"call_tool": true, "invoke_tool": true, "run_tool": true, "execute_tool": true,
		"run_action": true, "execute_action": true, "invoke_capability": true, "use_tool": true, "execute_tools": true,
		// Discovery.
		"list_tools": true, "get_tools": true, "find_tools": true, "describe_tools": true, "get_tool_schema": true,
		"list_available_tools": true, "get_capabilities": true, "list_capabilities": true,
		"enableToolset": true, "list_available_toolsets": true, "get_toolset_tools": true,
		"find_tool": true, "search_tool": true, "get_tool": true,
		// Case and separators.
		"searchTools": true, "CALL_CAPABILITY": true, "call-tool": true,
		// Namespaced: the verb may be any word, the object is the whole rest.
		"composio_search_tools": true, "COMPOSIO_SEARCH_TOOLS": true, "myserver_call_tool": true,
		// Plural schemas and mcp_tools.
		"COMPOSIO_GET_TOOL_SCHEMAS": true, "list_mcp_tools": true, "listMCPTools": true,
		// Recorded noun-use false positives (SCHEMA.md): any word can be the verb.
		"get_last_run_action": true, "slack_run_action": true, "jira_get_capabilities": true,
		// Recorded misses (SCHEMA.md): Stainless-style names.
		"list_api_endpoints": false, "get_api_endpoint_schema": false, "invoke_api_endpoint": false,

		// The object is not listed.
		"list_projects": false, "get_service": false, "search_documents": false,
		"invoke_function": false, "call_api": false,
		// Code mode belongs to the schema rules.
		"run_query": false, "execute_sql": false, "run_workflow": false, "run_tests": false,
		// action is a dispatch object only.
		"list_actions": false, "get_action": false,
		// The object is the whole remainder of the name.
		"run_tool_tests": false, "get_tool_usage": false, "list_tool_calls": false, "x_run_tool_tests": false,
		"call_capability_v2": false,
		// The verb must be a whole word.
		"recall_tool": false, "rerun_action": false,
		// No verb + object split.
		"calltool": false, "toolbox": false, "tool_call": false, "capability": false,
		"get_prompt": false, "create_project": false, "execute": false, "gateway": false,
	}
	for name, want := range cases {
		fs := check(t, rules.Input{Run: run(file("viewer", "default", name))})
		if got := len(pointers(fs, pdID)) == 1; got != want {
			t.Errorf("%q fires = %v, want %v", name, got, want)
		}
	}
}

func TestPointerAndTool(t *testing.T) {
	fs := check(t, rules.Input{Run: run(file("viewer", "default", "search_tools"), file("viewer", "ops", "load_x"))})
	if got := pointers(fs, pdID); !slices.Equal(got, []string{"viewer/search_tools", "viewer@ops/load_x"}) {
		t.Fatalf("pointers = %v", got)
	}
	for _, f := range fs {
		if f.Tool == "" || f.Engine != "fastassert" || f.Location.File != "fastassert.lock" {
			t.Errorf("finding = %+v", f)
		}
	}
}

func TestScopeSkipsOtherRoles(t *testing.T) {
	admin := file("admin", "default", "search_tools")
	admin.Evidence = []surface.Evidence{{RuleID: surface.RulePaginationUnbounded, Kind: "tools"}}
	in := rules.Input{Run: run(file("viewer", "default", "read_file"), admin), Scope: []string{"viewer"}}
	if fs := check(t, in); len(fs) != 0 {
		t.Fatalf("findings for a role outside the scope: %+v", fs)
	}
}

func TestViewsSilence(t *testing.T) {
	cfg := &config.Config{Views: map[string][]string{"viewer": {"ops"}}}
	if fs := check(t, rules.Input{Run: run(file("viewer", "default", "search_tools")), Config: cfg}); len(fs) != 0 {
		t.Fatalf("views declared, still fired: %+v", fs)
	}
}

func TestDiscoveryAllEnabledSilences(t *testing.T) {
	cfg := &config.Config{Discovery: "all-enabled"}
	if fs := check(t, rules.Input{Run: run(file("viewer", "default", "search_tools")), Config: cfg}); len(fs) != 0 {
		t.Fatalf("all-enabled, still fired: %+v", fs)
	}
}

func TestDiscoveryViewsStillFires(t *testing.T) {
	cfg := &config.Config{Discovery: "views"}
	if fs := check(t, rules.Input{Run: run(file("viewer", "default", "search_tools")), Config: cfg}); len(pointers(fs, pdID)) != 1 {
		t.Fatalf("discovery: views without views: must still fire, got %+v", fs)
	}
}

func TestVolatileOnlyNoRefresh(t *testing.T) {
	in := rules.Input{Run: run(file("viewer", "default", "read_file")),
		Changes: []lock.Change{{Kind: "tool-added", Role: "viewer", View: "default", Key: "x"}}}
	if fs := check(t, in); len(pointers(fs, "SURFACE.refresh-needed")) != 0 {
		t.Fatalf("a non-cosmetic change raised refresh-needed: %+v", fs)
	}
}

func TestNilLockAndConfig(t *testing.T) {
	fs := check(t, rules.Input{Run: run(file("viewer", "default", "search_tools"))})
	if len(fs) != 1 || fs[0].Location.Line != 0 {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestMissingRuleErrors(t *testing.T) {
	p := pack(t)
	delete(p, "SURFACE.refresh-needed")
	if _, err := Check(rules.Input{Run: run(file("viewer", "default", "read_file"))}, p); err == nil {
		t.Fatal("Check accepted a pack without one of its rules")
	}
}

// TestOtherEvidenceIgnored: only pagination evidence raises pagination-unbounded.
func TestOtherEvidenceIgnored(t *testing.T) {
	f := file("viewer", "default", "read_file")
	f.Evidence = []surface.Evidence{{RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "read_file",
		Digest: "sha256:" + strings.Repeat("0", 64)}}
	if fs := check(t, rules.Input{Run: run(f)}); len(fs) != 0 {
		t.Fatalf("findings = %+v", fs)
	}
}

func tool(name string, props map[string]any) map[string]any {
	schema := map[string]any{"type": "object"}
	if props != nil {
		schema["properties"] = props
	}
	return map[string]any{"name": name, "inputSchema": schema}
}

func fileOf(role, view string, tools ...map[string]any) *surface.File {
	f := &surface.File{Role: role, View: view}
	for _, t := range tools {
		f.Tools = append(f.Tools, t)
	}
	return f
}

func TestParamsCanonical(t *testing.T) {
	pd := pack(t)[pdID]
	for _, k := range []string{"discoveryVerbs", "discoveryObjects", "dispatchVerbs", "dispatchObjects", "dispatchTargets", "dispatchArgs"} {
		if len(pd.Params[k]) == 0 {
			t.Errorf("params.%s is empty", k)
		}
		for _, v := range pd.Params[k] {
			if canon(v) != v {
				t.Errorf("params.%s value %q is not canonical (%q)", k, v, canon(v))
			}
		}
	}
}

func TestWords(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"callCapability", []string{"call", "capability"}},
		{"MCPTool", []string{"mcp", "tool"}},
		{"call__tool_", []string{"call", "tool"}},
		{"search_tools_v2", []string{"search", "tools", "v"}},
		{"CALL_CAPABILITY", []string{"call", "capability"}},
		{"call-tool.x y", []string{"call", "tool", "x", "y"}},
		{"", nil},
		{"_-_", nil},
		{"na\xc3\xa9_me", []string{"na\xc3\xa9", "me"}},
	}
	for _, c := range cases {
		if got := words(c.in); !slices.Equal(got, c.want) {
			t.Errorf("words(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := canon("callCapability"); got != "call_capability" {
		t.Errorf("canon = %q", got)
	}
}

func TestOddToolNames(t *testing.T) {
	long := "call_tool" + strings.Repeat("_x", 59) + "x" // exactly 128 bytes
	if len(long) != 128 {
		t.Fatalf("len(long) = %d", len(long))
	}
	cases := map[string]bool{
		"": false, "_": false, "call": false, "tool_call": false, "calltool": false,
		"call_" + strings.Repeat("x", 123): false,
		long:                               false,
		"1call_tool":                       true,
		"../../etc/passwd":                 false,
	}
	for name, want := range cases {
		fs := check(t, rules.Input{Run: run(file("viewer", "default", name))})
		if got := len(fs) == 1; got != want || len(fs) > 1 {
			t.Errorf("%q: %d findings, want fire=%v", name, len(fs), want)
		}
	}
}

func TestDispatchShape(t *testing.T) {
	str := map[string]any{"type": "string"}
	obj := map[string]any{"type": "object"}
	null := map[string]any{"type": "null"}
	anyOf := func(bs ...any) map[string]any { return map[string]any{"anyOf": bs} }
	zw := "to" + string(rune(0x200b)) + "ol"
	cases := []struct {
		name  string
		props map[string]any
		want  bool
	}{
		{"tool+arguments", map[string]any{"tool": str, "arguments": obj}, true},
		{"capability+optional arguments", map[string]any{"capability": str,
			"arguments": anyOf(map[string]any{"type": "object", "additionalProperties": true}, null)}, true},
		{"tool+args untyped", map[string]any{"tool": str, "args": map[string]any{}}, true},
		{"toolName with pattern", map[string]any{"toolName": map[string]any{"type": "string", "pattern": "^[a-z_]+$"},
			"arguments": map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{}}}}, true},
		{"optional capability", map[string]any{"capability": anyOf(str, null), "arguments": obj}, true},
		{"action+args map of strings", map[string]any{"action": str,
			"args": map[string]any{"type": "object", "additionalProperties": str}}, true},
		{"oneOf target", map[string]any{"tool_name": map[string]any{"oneOf": []any{null, str}}, "args": obj}, true},
		{"type list with string", map[string]any{"tool": map[string]any{"type": []any{"null", "string"}}, "args": obj}, true},

		// E4: bare name is not a target.
		{"name+arguments", map[string]any{"name": str, "arguments": obj}, false},
		{"tool enum", map[string]any{"tool": map[string]any{"type": "string", "enum": []any{"a", "b"}}, "arguments": obj}, false},
		{"tool const", map[string]any{"tool": map[string]any{"const": "x"}, "arguments": map[string]any{}}, false},
		{"tool integer", map[string]any{"tool": map[string]any{"type": "integer"}, "arguments": map[string]any{}}, false},
		{"arguments closed", map[string]any{"tool": str, "arguments": map[string]any{"type": "object", "additionalProperties": false}}, false},
		{"arguments unevaluated closed", map[string]any{"tool": str, "arguments": map[string]any{"type": "object", "unevaluatedProperties": false}}, false},
		{"arguments array", map[string]any{"tool": str, "arguments": map[string]any{"type": "array"}}, false},
		{"arguments $ref", map[string]any{"tool": str, "arguments": map[string]any{"$ref": "#/$defs/A"}}, false},
		{"arguments allOf", map[string]any{"tool": str, "arguments": map[string]any{"allOf": []any{obj}}}, false},
		{"parameters", map[string]any{"tool": str, "parameters": obj}, false},
		{"function_name+payload", map[string]any{"function_name": str, "payload": map[string]any{}}, false},
		{"query+params", map[string]any{"query": str, "params": obj}, false},
		{"code", map[string]any{"code": str}, false},
		{"tool alone", map[string]any{"tool": str}, false},
		{"arguments alone", map[string]any{"arguments": obj}, false},
		{"nested", map[string]any{"request": map[string]any{"properties": map[string]any{"tool": str, "arguments": obj}}}, false},
		{"zero-width", map[string]any{zw: str, "arguments": map[string]any{}}, false},
		// E1: anyOf decides when present.
		{"optional integer", map[string]any{"tool": anyOf(map[string]any{"type": "integer"}, null), "arguments": obj}, false},
		{"optional literal", map[string]any{"tool": anyOf(map[string]any{"type": "string", "enum": []any{"a", "b"}}, null), "arguments": obj}, false},
		{"optional array", map[string]any{"tool": str, "arguments": anyOf(map[string]any{"type": "array"}, null)}, false},
		{"anyOf not a list", map[string]any{"tool": map[string]any{"anyOf": "x"}, "arguments": obj}, false},
		{"outer enum with anyOf", map[string]any{"tool": map[string]any{"enum": []any{"a"}, "anyOf": []any{str}}, "arguments": obj}, false},
		{"boolean arguments", map[string]any{"tool": str, "arguments": true}, false},
	}
	for _, c := range cases {
		fs := check(t, rules.Input{Run: run(fileOf("viewer", "default", tool("gateway", c.props)))})
		if got := len(pointers(fs, pdID)) == 1; got != c.want {
			t.Errorf("%s: fires = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDispatchHostileSchemas(t *testing.T) {
	args := map[string]any{"type": "object"}
	withTool := func(v any) map[string]any { return map[string]any{"tool": v, "arguments": args} }
	deepBranches := make([]any, 10000)
	for i := range deepBranches {
		deepBranches[i] = map[string]any{"type": "integer"}
	}
	deepBranches[9999] = map[string]any{"type": "string"}
	// 10,000 levels of anyOf; the innermost branch is a free string. Recursion would fire.
	var deep any = map[string]any{"type": "string"}
	for range 10000 {
		deep = map[string]any{"anyOf": []any{deep}}
	}
	cases := []struct {
		name   string
		schema any
		want   bool
	}{
		{"nil", nil, false},
		{"string", "x", false},
		{"list", []any{}, false},
		{"bool", true, false},
		{"properties string", map[string]any{"properties": "x"}, false},
		{"tool true", map[string]any{"properties": withTool(true)}, false},
		{"tool 1", map[string]any{"properties": withTool(1)}, false},
		{"tool nil", map[string]any{"properties": withTool(nil)}, false},
		{"tool list", map[string]any{"properties": withTool([]any{})}, false},
		{"type 5", map[string]any{"properties": withTool(map[string]any{"type": 5})}, false},
		{"type [string,5]", map[string]any{"properties": withTool(map[string]any{"type": []any{"string", 5}})}, true},
		{"type list of maps", map[string]any{"properties": withTool(map[string]any{"type": []any{map[string]any{}, []any{}}})}, false},
		{"additionalProperties a map", map[string]any{"properties": map[string]any{"tool": map[string]any{"type": "string"},
			"arguments": map[string]any{"additionalProperties": map[string]any{"x": []any{}}}}}, true},
		{"enum not a list", map[string]any{"properties": withTool(map[string]any{"type": "string", "enum": "notalist"})}, false},
		{"anyOf string", map[string]any{"properties": withTool(map[string]any{"anyOf": "x"})}, false},
		{"10,000 branches", map[string]any{"properties": withTool(map[string]any{"anyOf": deepBranches})}, true},
		{"10,000 deep", map[string]any{"properties": withTool(deep)}, false},
		// canon of the name is "tool", so only the length skip keeps it silent.
		{"1 MB property name", map[string]any{"properties": map[string]any{
			strings.Repeat("_", 1<<20) + "tool": map[string]any{"type": "string"}, "arguments": args}}, false},
		{"65-byte property name", map[string]any{"properties": map[string]any{
			strings.Repeat("_", 61) + "tool": map[string]any{"type": "string"}, "arguments": args}}, false},
		{"64-byte property name", map[string]any{"properties": map[string]any{
			strings.Repeat("_", 60) + "tool": map[string]any{"type": "string"}, "arguments": args}}, true},
	}
	for _, c := range cases {
		f := &surface.File{Role: "viewer", View: "default", Tools: []any{map[string]any{"name": "gateway", "inputSchema": c.schema}}}
		fs := check(t, rules.Input{Run: run(f)})
		if got := len(pointers(fs, pdID)) == 1; got != c.want {
			t.Errorf("%s: fires = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestManyTools(t *testing.T) {
	t.Run("one meta-tool among look-alikes", func(t *testing.T) {
		f := &surface.File{Role: "viewer", View: "default"}
		for i := 1; i < 5000; i++ {
			props := map[string]any{"tool": map[string]any{"type": "string"}, "parameters": map[string]any{"type": "object"}}
			for q := 1; q <= 60; q++ {
				props[fmt.Sprintf("q%d", q)] = map[string]any{"type": "string"}
			}
			f.Tools = append(f.Tools, tool(fmt.Sprintf("t%04d", i), props))
		}
		f.Tools = append(f.Tools, tool("call_capability", nil))
		if got := pointers(check(t, rules.Input{Run: run(f)}), pdID); !slices.Equal(got, []string{"viewer/call_capability"}) {
			t.Fatalf("pointers = %v", got)
		}
	})
	t.Run("every tool a meta-tool", func(t *testing.T) {
		f := &surface.File{Role: "viewer", View: "default"}
		for i := range 5000 {
			f.Tools = append(f.Tools, tool(fmt.Sprintf("call_tool_%d", i), nil))
		}
		got := pointers(check(t, rules.Input{Run: run(f)}), pdID)
		if len(got) != 5000 || len(slices.Compact(got)) != 5000 {
			t.Fatalf("%d findings", len(got))
		}
	})
}

func TestSuppressionCoversShapes(t *testing.T) {
	tools := func() *surface.Set {
		return run(fileOf("viewer", "default", tool("call_capability", nil), tool("list_all_capabilities", nil),
			tool("gateway", map[string]any{"tool": map[string]any{"type": "string"}, "args": map[string]any{"type": "object"}})))
	}
	for _, cfg := range []*config.Config{{Discovery: "all-enabled"}, {Views: map[string][]string{"viewer": {"ops"}}}} {
		if fs := check(t, rules.Input{Run: tools(), Config: cfg}); len(fs) != 0 {
			t.Errorf("config %+v: still fired: %+v", cfg, fs)
		}
	}
	got := pointers(check(t, rules.Input{Run: tools(), Config: &config.Config{Discovery: "views"}}), pdID)
	if !slices.Equal(got, []string{"viewer/call_capability", "viewer/gateway", "viewer/list_all_capabilities"}) {
		t.Fatalf("discovery: views without views: pointers = %v", got)
	}
}

func TestOneFindingPerTool(t *testing.T) {
	cc := tool("call_capability", map[string]any{"capability": map[string]any{"type": "string"}, "arguments": map[string]any{"type": "object"}})
	if !isDispatcher(pack(t)[pdID], cc["inputSchema"]) {
		t.Fatal("the schema must match the structural trigger too")
	}
	if got := pointers(check(t, rules.Input{Run: run(fileOf("viewer", "default", cc))}), pdID); len(got) != 1 {
		t.Fatalf("pointers = %v", got)
	}
}
