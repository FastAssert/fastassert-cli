package rules

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/FastAssert/fastassert-cli/internal/config"
)

func TestCoreLoads(t *testing.T) {
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for id := range p {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	want := []string{
		"MCP01.secrets.known-token",
		"MCP02.roles.destructive-visible-low", "MCP02.roles.gained-visibility", "MCP02.roles.role-removed",
		"MCP02.schema.additional-properties", "MCP02.schema.not-analyzable", "MCP02.schema.path-unbounded",
		"MCP02.schema.unconstrained-string", "MCP02.schema.url-unbounded", "MCP02.schema.widened",
		"MCP03.poison.description-truncated", "MCP03.poison.encoded-run", "MCP03.poison.hidden-markup",
		"MCP03.poison.hidden-unicode", "MCP03.poison.sensitive-path", "MCP03.poison.tool-name-invalid",
		"SURFACE.pagination-unbounded", "SURFACE.progressive-discovery", "SURFACE.refresh-needed",
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	sev := map[string]Severity{
		"SURFACE.progressive-discovery": Medium,
		"SURFACE.pagination-unbounded":  High,
		"SURFACE.refresh-needed":        Info,
	}
	for id, s := range sev {
		r := p[id]
		if r.Ref != "" {
			t.Errorf("%s ref = %q, want empty", id, r.Ref)
		}
		if r.Severity != s {
			t.Errorf("%s severity = %v, want %v", id, r.Severity, s)
		}
		if r.OWASP != "" {
			t.Errorf("%s owasp = %q, want empty", id, r.OWASP)
		}
		if r.Family != "surface" || r.ID != id || r.Message == "" || r.Fix == "" {
			t.Errorf("%s = %+v", id, r)
		}
	}
	pd := p["SURFACE.progressive-discovery"]
	if !slices.Equal(pd.Params["names"], []string{"search_tools", "enable_toolset", "list_toolsets"}) ||
		!slices.Equal(pd.Params["prefixes"], []string{"load_"}) {
		t.Errorf("progressive-discovery params = %v", pd.Params)
	}
	shape := map[string][]string{
		"discoveryVerbs": {"search", "list", "get", "find", "describe", "enable"},
		"discoveryObjects": {"tools", "toolsets", "capabilities", "tool_schema", "capability_schema", "all_tools",
			"all_capabilities", "available_tools", "available_capabilities", "toolset", "available_toolsets", "toolset_tools", "tool",
			"tool_schemas", "capability_schemas", "mcp_tools"},
		"dispatchVerbs":   {"call", "invoke", "run", "execute", "use"},
		"dispatchObjects": {"tool", "capability", "action", "tools"},
		"dispatchTargets": {"tool", "tool_name", "capability", "capability_name", "action", "action_name"},
		"dispatchArgs":    {"arguments", "args"},
	}
	for k, want := range shape {
		if !slices.Equal(pd.Params[k], want) {
			t.Errorf("progressive-discovery params.%s = %v, want %v", k, pd.Params[k], want)
		}
	}
	if len(pd.Params) != 2+len(shape) {
		t.Errorf("progressive-discovery takes %d params, want %d", len(pd.Params), 2+len(shape))
	}
	if len(p["SURFACE.refresh-needed"].Params) != 0 || len(p["SURFACE.pagination-unbounded"].Params) != 0 {
		t.Error("only progressive-discovery takes params")
	}
}

func TestCoreLoadsSchemaFamily(t *testing.T) {
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	sev := map[string]Severity{
		"MCP02.schema.unconstrained-string":  High,
		"MCP02.schema.path-unbounded":        High,
		"MCP02.schema.url-unbounded":         Medium, // cli#99
		"MCP02.schema.additional-properties": Info,
		"MCP02.schema.widened":               High,
		"MCP02.schema.not-analyzable":        High,
	}
	for id, s := range sev {
		r := p[id]
		if r.Severity != s || r.Family != "schema" || r.ID != id || r.OWASP != "MCP02:2025" ||
			r.Message == "" || r.Fix == "" {
			t.Errorf("%s = %+v", id, r)
		}
		if !strings.HasPrefix(r.Ref, "https://owasp.org/") || strings.ContainsAny(r.Ref, " \r\n") {
			t.Errorf("%s ref = %q", id, r.Ref)
		}
	}
	params := map[string]map[string][]string{
		"MCP02.schema.unconstrained-string": {
			"exec":         {"cmd", "command", "exec", "shell", "script", "eval", "sql", "image", "entrypoint"},
			"note":         {"message", "comment", "note", "title", "description", "label", "element", "reason", "summary"},                              // cli#99
			"imageContext": {"container", "containerd", "docker", "podman", "nerdctl", "oci", "pod", "kube", "kubectl", "kubernetes", "helm", "compose"}, // cli#21
		},
		"MCP02.schema.path-unbounded": {
			"path":          {"path", "file", "filename", "filepath", "dir", "directory", "folder"},
			"dirQualifiers": {"working", "base", "root", "output", "input", "src", "dest", "target", "cache", "tmp", "temp"},
			"inDocument":    {"object"}, // cli#21, B23
		},
		"MCP02.schema.url-unbounded": {"url": {"url", "uri", "endpoint", "href", "link", "webhook"}}, // host is not url-classified in v0.1
	}
	for id, want := range params {
		got := p[id].Params
		if len(got) != len(want) {
			t.Errorf("%s params = %v", id, got)
		}
		for k, v := range want {
			if !slices.Equal(got[k], v) {
				t.Errorf("%s params.%s = %v, want %v", id, k, got[k], v)
			}
		}
	}
	for _, id := range []string{"MCP02.schema.additional-properties", "MCP02.schema.widened", "MCP02.schema.not-analyzable"} {
		if len(p[id].Params) != 0 {
			t.Errorf("%s takes no params", id)
		}
	}
	// cli#67: the controls that work when the server cannot know the path in advance; no MCP roots.
	const pathFix = "Pin it in the schema (an enum, or an anchored directory or file-name pattern that rejects ..). If the path cannot be known in advance, resolve it on the server under one base directory (realpath, os.Root or openat2 RESOLVE_BENEATH), refuse .ssh, .aws, .gnupg and .env, confirm writes, deletes and uploads, and suppress with a reason and expiry"
	if got := p["MCP02.schema.path-unbounded"].Fix; got != pathFix {
		t.Errorf("path-unbounded fix = %q, want %q", got, pathFix)
	}
}

const okSchemaRule = "id: MCP02.schema.widened\nseverity: high\nowasp: MCP02:2025\nref: https://owasp.org/x\nmessage: m\nfix: f\n"

func TestRefRules(t *testing.T) {
	if _, err := Load(fstest.MapFS{"schema/MCP02.schema.widened.yaml": {Data: []byte(okSchemaRule)}}); err != nil {
		t.Fatal(err)
	}
	noRef := strings.Replace(okSchemaRule, "ref: https://owasp.org/x\n", "", 1)
	if _, err := Load(fstest.MapFS{"schema/MCP02.schema.widened.yaml": {Data: []byte(noRef)}}); err == nil {
		t.Error("MCP rule without ref accepted")
	}
	twoLine := strings.Replace(okSchemaRule, "ref: https://owasp.org/x", "ref: \"a\\nb\"", 1)
	if _, err := Load(fstest.MapFS{"schema/MCP02.schema.widened.yaml": {Data: []byte(twoLine)}}); err == nil {
		t.Error("two-line ref accepted")
	}
	withRef := okRule + "ref: https://owasp.org/x\n"
	if _, err := Load(fstest.MapFS{"surface/SURFACE.refresh-needed.yaml": {Data: []byte(withRef)}}); err == nil {
		t.Error("SURFACE rule with ref accepted")
	}
}

const okRule = "id: SURFACE.refresh-needed\nseverity: info\nowasp: \"\"\nmessage: m\nfix: f\n"

func TestLoadAcceptsMinimal(t *testing.T) {
	p, err := Load(fstest.MapFS{
		"SCHEMA.md":                           {Data: []byte("# schema\n")},
		"surface/SURFACE.refresh-needed.yaml": {Data: []byte(okRule)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 1 {
		t.Fatalf("len = %d", len(p))
	}
}

func TestLoadRejects(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"unknown key": {"surface/SURFACE.refresh-needed.yaml": {Data: []byte(okRule + "extra: 1\n")}},
		"bad severity": {"surface/SURFACE.refresh-needed.yaml": {Data: []byte(
			strings.Replace(okRule, "severity: info", "severity: severe", 1))}},
		"id not file name": {"surface/SURFACE.other.yaml": {Data: []byte(okRule)}},
		"wrong family dir": {"schema/SURFACE.refresh-needed.yaml": {Data: []byte(okRule)}},
		"foreign id in surface": {"surface/MCP02.schema.x.yaml": {Data: []byte(
			strings.Replace(okRule, "SURFACE.refresh-needed", "MCP02.schema.x", 1))}},
		"nested directory": {
			"surface/SURFACE.refresh-needed.yaml":     {Data: []byte(okRule)},
			"surface/sub/SURFACE.refresh-needed.yaml": {Data: []byte(okRule)},
		},
		"empty fix": {"surface/SURFACE.refresh-needed.yaml": {Data: []byte(
			strings.Replace(okRule, "fix: f", "fix: \"\"", 1))}},
		"two-line message": {"surface/SURFACE.refresh-needed.yaml": {Data: []byte(
			strings.Replace(okRule, "message: m", "message: \"m\\nn\"", 1))}},
		"params on refresh-needed": {"surface/SURFACE.refresh-needed.yaml": {Data: []byte(okRule + "params:\n  names: [x]\n")}},
		"unknown param": {"surface/SURFACE.progressive-discovery.yaml": {Data: []byte(
			strings.Replace(okRule, "SURFACE.refresh-needed", "SURFACE.progressive-discovery", 1) + "params:\n  other: [x]\n")}},
		"stray file": {
			"surface/SURFACE.refresh-needed.yaml": {Data: []byte(okRule)},
			"surface/notes.txt":                   {Data: []byte("x")},
		},
	}
	for name, fsys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(fsys); err == nil {
				t.Fatal("Load accepted it")
			}
		})
	}
}

func TestParseSeverity(t *testing.T) {
	for _, s := range []string{"info", "low", "medium", "high", "critical"} {
		v, err := ParseSeverity(s)
		if err != nil || v.String() != s {
			t.Errorf("ParseSeverity(%q) = %v, %v", s, v, err)
		}
	}
	if Info >= Low || Low >= Medium || Medium >= High || High >= Critical {
		t.Error("severity order")
	}
	if _, err := ParseSeverity("HIGH"); err == nil {
		t.Error(`ParseSeverity("HIGH") accepted`)
	}
}

// TestCoreLoadsRolesFamily (cli#55): the three MCP02.roles.* rules, their severities and the
// destructive name list.
func TestCoreLoadsRolesFamily(t *testing.T) {
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"MCP02.roles.destructive-visible-low", "MCP02.roles.gained-visibility", "MCP02.roles.role-removed"} {
		r, ok := p[id]
		if !ok || r.Severity != High || r.Family != "roles" || r.ID != id || r.OWASP != "MCP02:2025" ||
			r.Ref != "https://owasp.org/www-project-mcp-top-10/" || r.Message == "" || r.Fix == "" {
			t.Errorf("%s = %+v", id, r)
		}
	}
	want := []string{"delete", "del", "remove", "rm", "drop", "destroy", "purge", "truncate", "wipe", "erase",
		"kill", "terminate", "revoke", "reset", "overwrite", "shutdown", "uninstall", "unlink"}
	dvl := p["MCP02.roles.destructive-visible-low"]
	if len(dvl.Params) != 1 || !slices.Equal(dvl.Params["names"], want) {
		t.Errorf("destructive-visible-low params = %v", dvl.Params)
	}
	for _, id := range []string{"MCP02.roles.gained-visibility", "MCP02.roles.role-removed"} {
		if len(p[id].Params) != 0 {
			t.Errorf("%s takes no params", id)
		}
	}
	if p["MCP02.roles.destructive-visible-low"].Message != "A destructive tool is visible to a role below the top role" ||
		p["MCP02.roles.gained-visibility"].Message != "A tool is newly visible to a role below the top role" ||
		p["MCP02.roles.role-removed"].Message != "A role in the base fastassert.lock is missing from this change's fastassert.lock" {
		t.Error("roles messages differ from the plan")
	}
	// The fix is true in both modes: in CI the base lockfile is compared, so lock --update in the
	// change does not accept a gained tool (fix round 1).
	if p["MCP02.roles.gained-visibility"].Fix != "Check the role should see this tool. Locally, run fastassert lock --update; in CI, accept it with a suppression in the base config" {
		t.Errorf("gained-visibility fix = %q", p["MCP02.roles.gained-visibility"].Fix)
	}
}

// TestCoreLoadsPoisonFamily (cli#56): the deterministic poison rules, severities as in the
// spec (TECH-SPEC: a tool name outside the pattern and a cut description are HIGH).
func TestCoreLoadsPoisonFamily(t *testing.T) {
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	for id, sev := range map[string]Severity{
		"MCP03.poison.hidden-unicode":        High,
		"MCP03.poison.hidden-markup":         Medium,
		"MCP03.poison.encoded-run":           Medium,
		"MCP03.poison.sensitive-path":        Low,
		"MCP03.poison.tool-name-invalid":     High,
		"MCP03.poison.description-truncated": High,
	} {
		r, ok := p[id]
		if !ok || r.Severity != sev || r.Family != "poison" || r.ID != id || r.OWASP != "MCP03:2025" ||
			r.Ref != "https://owasp.org/www-project-mcp-top-10/" || r.Message == "" || r.Fix == "" {
			t.Errorf("%s = %+v", id, r)
		}
		if id != "MCP03.poison.sensitive-path" && len(r.Params) != 0 {
			t.Errorf("%s takes no params", id)
		}
	}
	want := []string{"/.ssh", ".ssh/", "id_rsa", "id_ed25519", "/.aws", ".aws/credentials", ".env", "/etc/passwd",
		"/etc/shadow", ".gnupg", ".netrc", ".npmrc", ".pypirc", ".docker/config.json", ".kube/config", ".git-credentials"}
	if sp := p["MCP03.poison.sensitive-path"]; len(sp.Params) != 1 || !slices.Equal(sp.Params["paths"], want) {
		t.Errorf("sensitive-path params = %v", sp.Params)
	}
}

const naRule = "id: MCP02.schema.not-analyzable\nseverity: high\nowasp: MCP02:2025\nref: https://owasp.org/x\nmessage: m\nfix: f\n"

// TestRuleFixesLoad: fixes maps a detail to one line, only for the rules in allowedFixes (cli#83).
func TestRuleFixesLoad(t *testing.T) {
	load := func(file, data string) (Pack, error) {
		return Load(fstest.MapFS{file: {Data: []byte(data)}})
	}
	const na = "schema/MCP02.schema.not-analyzable.yaml"
	p, err := load(na, naRule+"fixes:\n  repeat-limit: \"keep it small\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := p["MCP02.schema.not-analyzable"].Fixes; len(got) != 1 || got["repeat-limit"] != "keep it small" {
		t.Errorf("fixes = %v", got)
	}
	for name, data := range map[string]string{
		"multi-line value": naRule + "fixes:\n  repeat-limit: \"a\\nb\"\n",
		"empty value":      naRule + "fixes:\n  repeat-limit: \"\"\n",
		"empty key":        naRule + "fixes:\n  \"\": x\n",
	} {
		if _, err := load(na, data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := load("schema/MCP02.schema.widened.yaml", okSchemaRule+"fixes:\n  type-grew: x\n"); err == nil {
		t.Error("fixes on a rule not in allowedFixes accepted")
	}

	core, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	const (
		naFix     = `Simplify the schema: fewer or smaller $refs, valid keywords, and a pattern Go's RE2 accepts (no lookaround, no \p classes, repeat counts of 1000 or less)`
		repeatFix = `Keep repeat counts at 1000 or less, multiplied through nested groups, with min not above max; put a length limit in maxLength`
		usFix     = `Add an enum, a pattern Go's RE2 accepts (for an ID, its exact format; repeat counts of 1000 or less, no lookaround) or maxLength, or stop accepting free text there`
		badPatFix = `The pattern cannot be checked: keep repeat counts at 1000 or less and avoid lookaround, or put the bound in maxLength`
		budgetFix = `Too many distinct patterns to check in one run; this one was not checked, so the parameter counts as unconstrained`
		// cli#99: why this field matters, and the way out when the server only stores it.
		destructiveFix = `This tool is marked destructive and this value shapes what it does: constrain it with an enum, pattern or maxLength, or suppress it if the server only stores it`
		noteFix        = `Free text on a destructive tool; usually safe to leave, add maxLength if the server stores it`
	)
	// cli#21: a filename says when it matters, like url-unbounded.
	const fileNameFix = `A file name the server may write or only store: pin it with a pattern that allows no slash and no .., or confine it on the server under one directory; suppress it if the server only stores the name`
	if got := core["MCP02.schema.path-unbounded"].Fixes; len(got) != 1 || got["file-name"] != fileNameFix {
		t.Errorf("path-unbounded fixes = %v", got)
	}
	// cli#99: url-unbounded says when it matters.
	if r := core["MCP02.schema.url-unbounded"]; r.Message != "A URL parameter accepts any address; if the server fetches it, an agent can make it fetch anything" ||
		r.Fix != "If the server fetches this URL, pin the scheme and host with a pattern or an enum; if it only stores or shows it, suppress it here" {
		t.Errorf("url-unbounded message = %q, fix = %q", r.Message, r.Fix)
	}
	if r := core["MCP02.schema.not-analyzable"]; r.Fix != naFix || len(r.Fixes) != 1 || r.Fixes["repeat-limit"] != repeatFix {
		t.Errorf("not-analyzable fix = %q, fixes = %v", r.Fix, r.Fixes)
	}
	us := core["MCP02.schema.unconstrained-string"]
	if us.Fix != usFix || len(us.Fixes) != 5 {
		t.Errorf("unconstrained-string fix = %q, fixes = %v", us.Fix, us.Fixes)
	}
	for d, want := range map[string]string{"repeat-limit": badPatFix, "pattern-unanalysable": badPatFix, "check-budget": budgetFix,
		"destructive-hint": destructiveFix, "note-field": noteFix} {
		if us.Fixes[d] != want {
			t.Errorf("unconstrained-string fixes[%s] = %q, want %q", d, us.Fixes[d], want)
		}
	}
}

const usRule = "id: MCP02.schema.unconstrained-string\nseverity: high\nowasp: MCP02:2025\nref: https://owasp.org/x\nmessage: m\nfix: f\n"

// TestParamTokens (cli#99): unconstrained-string takes note beside exec; a param list is never
// empty; a token-list param holds only lower-case ASCII letters (what rules.Tokens
// yields), so a token that could never match is refused, not silently dead.
func TestParamTokens(t *testing.T) {
	load := func(file, data string) error {
		_, err := Load(fstest.MapFS{file: {Data: []byte(data)}})
		return err
	}
	const us = "schema/MCP02.schema.unconstrained-string.yaml"
	if err := load(us, usRule+"params:\n  exec: [cmd]\n  note: [message, note]\n"); err != nil {
		t.Fatalf("note on unconstrained-string: %v", err)
	}
	for _, c := range []struct{ name, file, data, want string }{
		{"empty list", us, usRule + "params:\n  note: []\n", "params.note is empty"},
		{"null list", us, usRule + "params:\n  note:\n", "params.note is empty"},
		{"empty list on another rule", "surface/SURFACE.progressive-discovery.yaml",
			strings.Replace(okRule, "SURFACE.refresh-needed", "SURFACE.progressive-discovery", 1) + "params:\n  names: []\n", "params.names is empty"},
		{"upper-case token", us, usRule + "params:\n  note: [Message]\n", `params.note: "Message" is not a name token`},
		{"token with a space", us, usRule + "params:\n  exec: [\"run cmd\"]\n", `params.exec: "run cmd" is not a name token`},
		{"token with an underscore", us, usRule + "params:\n  exec: [run_cmd]\n", `params.exec: "run_cmd" is not a name token`},
		// fix round 1: Tokens splits on digits, so a digit never matches.
		{"token with a digit", us, usRule + "params:\n  exec: [s3]\n", `params.exec: "s3" is not a name token (lower-case a-z only)`},
		{"note on path-unbounded", "schema/MCP02.schema.path-unbounded.yaml",
			strings.Replace(usRule, "unconstrained-string", "path-unbounded", 1) + "params:\n  note: [message]\n", "params.note is not a parameter of MCP02.schema.path-unbounded"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := load(c.file, c.data)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

// TestTokenCheckByDefault (fix round 1): every rule's params are token-checked unless the rule is
// on the exemption list, so a new rule gets the check without opting in.
func TestTokenCheckByDefault(t *testing.T) {
	const id = "MCP02.schema.future-rule"
	allowedParams[id] = []string{"names"}
	t.Cleanup(func() { delete(allowedParams, id) })
	rule := strings.Replace(usRule, "unconstrained-string", "future-rule", 1)
	load := func(v string) error {
		_, err := Load(fstest.MapFS{"schema/" + id + ".yaml": {Data: []byte(rule + "params:\n  names: [" + v + "]\n")}})
		return err
	}
	if err := load("delete"); err != nil {
		t.Fatalf("token value refused: %v", err)
	}
	if err := load("load_"); err == nil || !strings.Contains(err.Error(), `"load_" is not a name token`) {
		t.Fatalf("non-token value on a new rule: err = %v", err)
	}
	for id := range tokenExempt {
		if tokenExempt[id] == "" {
			t.Errorf("%s: exemption without a reason", id)
		}
	}
	if len(tokenExempt) != 2 || tokenExempt["SURFACE.progressive-discovery"] == "" || tokenExempt["MCP03.poison.sensitive-path"] == "" {
		t.Errorf("tokenExempt = %v", tokenExempt)
	}
}

// TestCoreLoadsSecretsFamily (cli#19): a known token is HIGH, and an override may cap it or turn
// it off, since a placeholder in documentation is a legitimate case.
func TestCoreLoadsSecretsFamily(t *testing.T) {
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	const id = "MCP01.secrets.known-token"
	r, ok := p[id]
	if !ok || r.Severity != High || r.Family != "secrets" || r.ID != id || r.OWASP != "MCP01:2025" ||
		r.Ref != "https://owasp.org/www-project-mcp-top-10/" || r.Message == "" || r.Fix == "" || len(r.Params) != 0 {
		t.Errorf("%s = %+v", id, r)
	}
	if failClosed[id] || !config.Suppressible(id) {
		t.Errorf("%s must be suppressible and open to overrides", id)
	}
}
