package rules

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/config"
)

// stem is Strip("address"), spelled in two parts for the spell checker.
const stem = "addre" + "s"

const (
	pathRule = "MCP02.schema.path-unbounded"
	urlRule  = "MCP02.schema.url-unbounded"
	strRule  = "MCP02.schema.unconstrained-string"
	discRule = "SURFACE.progressive-discovery"
	sensRule = "MCP03.poison.sensitive-path"
)

func core(t *testing.T) Pack {
	t.Helper()
	p, err := Core()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func edit(key string, add, remove []string) map[string]config.ParamEdit {
	return map[string]config.ParamEdit{key: {Add: add, Remove: remove}}
}

func ovr(rule, sev string, params map[string]config.ParamEdit) config.Override {
	return config.Override{Rule: rule, Severity: sev, Params: params, Reason: "r"}
}

// TestCheckOverridesAccepts (cli#117): overrides the pack can apply.
func TestCheckOverridesAccepts(t *testing.T) {
	p := core(t)
	for name, ovs := range map[string][]config.Override{
		"cap":                    {ovr(pathRule, "medium", nil)},
		"off":                    {ovr(pathRule, "off", nil)},
		"remove":                 {ovr(pathRule, "", edit("path", nil, []string{"path"}))},
		"remove plural":          {ovr(pathRule, "", edit("path", nil, []string{"paths"}))},
		"empty a list":           {ovr(pathRule, "", edit("path", nil, []string{"path", "file", "filename", "filepath", "dir", "directory", "folder"}))},
		"moved from path to url": {ovr(pathRule, "", edit("path", nil, []string{"file"})), ovr(urlRule, "", edit("url", []string{"file"}, nil))},
		"plural add":             {ovr(strRule, "", edit("exec", []string{"args"}, nil))},
		"ss noun":                {ovr(urlRule, "", edit("url", []string{"address"}, nil))},
		"qualifier":              {ovr(pathRule, "", edit("dirQualifiers", []string{"scratch"}, nil))},
		"discovery object":       {ovr(discRule, "", edit("discoveryObjects", []string{"tool_list"}, nil))},
		"discovery name":         {ovr(discRule, "", edit("names", []string{"Search-Tools_2"}, nil))},
		"sensitive path":         {ovr(sensRule, "", edit("paths", []string{"/.corp-key"}, nil))},
		"roles name":             {ovr("MCP02.roles.destructive-visible-low", "", edit("names", []string{"archive"}, nil))},
		"info cap":               {ovr(urlRule, "info", nil)},
		// dir is a path only when qualified and image an exec only in a container context, so an
		// unqualified foo_dir or foo_image falls through to the later lists.
		"url dir":    {ovr(urlRule, "", edit("url", []string{"dir"}, nil))},
		"exec dir":   {ovr(strRule, "", edit("exec", []string{"dir"}, nil))},
		"note image": {ovr(strRule, "", edit("note", []string{"image"}, nil))},
	} {
		if err := CheckOverrides(p, ovs); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestCheckOverridesRefuses: every override the pack cannot apply, or that would do nothing, is
// a config error naming its key path.
func TestCheckOverridesRefuses(t *testing.T) {
	p := core(t)
	for _, c := range []struct {
		name string
		ovs  []config.Override
		path string
	}{
		{"unknown rule", []config.Override{ovr("MCP02.schema.nope", "low", nil)}, "overrides[0].rule"},
		{"surface change kind", []config.Override{ovr("SURFACE.tool-added", "low", nil)}, "overrides[0].rule"},
		{"gate", []config.Override{ovr("GATE.config-loosened", "low", nil)}, "overrides[0].rule"},
		{"role removed", []config.Override{ovr("MCP02.roles.role-removed", "medium", nil)}, "overrides[0].rule"},
		{"pagination", []config.Override{ovr("SURFACE.pagination-unbounded", "off", nil)}, "overrides[0].rule"},
		{"not-analyzable off", []config.Override{ovr("MCP02.schema.not-analyzable", "off", nil)}, "overrides[0].severity"},
		{"description-truncated cap", []config.Override{ovr("MCP03.poison.description-truncated", "low", nil)}, "overrides[0].severity"},
		{"tool-name-invalid off", []config.Override{ovr("MCP03.poison.tool-name-invalid", "off", nil)}, "overrides[0].severity"},
		{"cap at ceiling", []config.Override{ovr(urlRule, "medium", nil)}, "overrides[0].severity"},
		{"cap above ceiling", []config.Override{ovr(urlRule, "high", nil)}, "overrides[0].severity"},
		{"cap at high", []config.Override{ovr(pathRule, "high", nil)}, "overrides[0].severity"},
		{"key not taken", []config.Override{ovr(pathRule, "", edit("url", []string{"a"}, nil))}, "overrides[0].params.url"},
		{"no params rule", []config.Override{ovr("MCP02.schema.widened", "", edit("names", []string{"a"}, nil))}, "overrides[0].params.names"},
		{"capital word", []config.Override{ovr(pathRule, "", edit("path", []string{"Route"}, nil))}, "overrides[0].params.path.add[0]"},
		{"digit word", []config.Override{ovr(pathRule, "", edit("path", []string{"r0ute"}, nil))}, "overrides[0].params.path.add[0]"},
		{"verb with underscore", []config.Override{ovr(discRule, "", edit("discoveryVerbs", []string{"list_all"}, nil))}, "overrides[0].params.discoveryVerbs.add[0]"},
		{"object with dash", []config.Override{ovr(discRule, "", edit("discoveryObjects", []string{"tool-list"}, nil))}, "overrides[0].params.discoveryObjects.add[0]"},
		{"object trailing _", []config.Override{ovr(discRule, "", edit("dispatchTargets", []string{"tool_"}, nil))}, "overrides[0].params.dispatchTargets.add[0]"},
		{"name with dot", []config.Override{ovr(discRule, "", edit("names", []string{"router.call"}, nil))}, "overrides[0].params.names.add[0]"},
		{"upper-case path", []config.Override{ovr(sensRule, "", edit("paths", []string{"/.SSH2"}, nil))}, "overrides[0].params.paths.add[0]"},
		{"backslash path", []config.Override{ovr(sensRule, "", edit("paths", []string{`c:\keys`}, nil))}, "overrides[0].params.paths.add[0]"},
		{"add present", []config.Override{ovr(pathRule, "", edit("path", []string{"file"}, nil))}, "overrides[0].params.path.add[0]"},
		{"add present after strip", []config.Override{ovr(strRule, "", edit("exec", []string{"commands"}, nil))}, "overrides[0].params.exec.add[0]"},
		{"remove absent", []config.Override{ovr(pathRule, "", edit("path", nil, []string{"route"}))}, "overrides[0].params.path.remove[0]"},
		{"url shadowed by path", []config.Override{ovr(urlRule, "", edit("url", []string{"folder"}, nil))}, "overrides[0].params.url.add[0]"},
		{"repeat after strip", []config.Override{ovr(urlRule, "", edit("url", []string{"route", "routes"}, nil))}, "overrides[0].params.url.add[1]"},
		{"image context matched through strip", []config.Override{ovr(strRule, "", edit("imageContext", []string{"pods"}, nil))}, "overrides[0].params.imageContext.add[0]"},
		{"name under a prefix", []config.Override{ovr(discRule, "", edit("names", []string{"load_x"}, nil))}, "overrides[0].params.names.add[0]"},
		{"name under an added prefix", []config.Override{ovr(discRule, "", map[string]config.ParamEdit{"prefixes": {Add: []string{"tools_"}}, "names": {Add: []string{"tools_x"}}})}, "overrides[0].params.names.add[0]"},
		{"url shadowed by an added path", []config.Override{ovr(pathRule, "", edit("path", []string{"foo"}, nil)), ovr(urlRule, "", edit("url", []string{"foo"}, nil))}, "overrides[1].params.url.add[0]"},
		{"exec shadowed by url", []config.Override{ovr(strRule, "", edit("exec", []string{"link"}, nil))}, "overrides[0].params.exec.add[0]"},
		{"note shadowed by exec", []config.Override{ovr(strRule, "", edit("note", []string{"script"}, nil))}, "overrides[0].params.note.add[0]"},
		{"orphan dirQualifiers", []config.Override{ovr(pathRule, "", map[string]config.ParamEdit{"path": {Remove: []string{"dir"}}, "dirQualifiers": {Add: []string{"scratch"}}})}, "overrides[0].params.dirQualifiers.add[0]"},
		{"orphan inDocument", []config.Override{ovr(pathRule, "", map[string]config.ParamEdit{"path": {Remove: []string{"path"}}, "inDocument": {Add: []string{"layer"}}})}, "overrides[0].params.inDocument.add[0]"},
		{"orphan imageContext", []config.Override{ovr(strRule, "", map[string]config.ParamEdit{"exec": {Remove: []string{"image"}}, "imageContext": {Add: []string{"lxc"}}})}, "overrides[0].params.imageContext.add[0]"},
		// the same gaps on the other side.
		{"remove repeat after strip", []config.Override{ovr(pathRule, "", edit("path", nil, []string{"path", "paths"}))}, "overrides[0].params.path.remove[1]"},
		{"image context matched through a later strip", []config.Override{ovr(strRule, "", edit("imageContext", []string{"ranchers", "rancher"}, nil))}, "overrides[0].params.imageContext.add[0]"},
		// a stem refused itself does not refuse its plural (bos goes, boss and bo stay).
		{"image context stem chain", []config.Override{ovr(strRule, "", edit("imageContext", []string{"boss", "bos", "bo"}, nil))}, "overrides[0].params.imageContext.add[1]"},
		{"image context plural of a listed stem's plural", []config.Override{ovr(strRule, "", edit("imageContext", []string{"podss", "pods"}, nil))}, "overrides[0].params.imageContext.add[1]"},
		{"orphan inDocument remove", []config.Override{ovr(pathRule, "", map[string]config.ParamEdit{"path": {Remove: []string{"path"}}, "inDocument": {Remove: []string{"object"}}})}, "overrides[0].params.inDocument.remove[0]"},
		// a prefix under a prefix matches nothing new.
		{"prefix under a prefix", []config.Override{ovr(discRule, "", edit("prefixes", []string{"load_tool_"}, nil))}, "overrides[0].params.prefixes.add[0]"},
		{"prefix under an added prefix", []config.Override{ovr(discRule, "", edit("prefixes", []string{"dyn_", "dyn_tool_"}, nil))}, "overrides[0].params.prefixes.add[1]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := CheckOverrides(p, c.ovs)
			var ce *config.Error
			if !errors.As(err, &ce) {
				t.Fatalf("err = %v, want a *config.Error", err)
			}
			if ce.Path != c.path {
				t.Errorf("path = %q, want %q (%v)", ce.Path, c.path, err)
			}
		})
	}
}

// TestEveryParamKeyHasAForm: a list key added to allowedParams without a word form fails here,
// and SARIF's reserved "tags" is never a key (it would be typed string[] in parameters).
func TestEveryParamKeyHasAForm(t *testing.T) {
	for rule, keys := range allowedParams {
		for _, k := range keys {
			if k == "tags" {
				t.Errorf("%s: params key tags collides with SARIF's reserved property", rule)
			}
			if _, ok := wordForms[[2]string{rule, k}]; !ok {
				t.Errorf("%s.%s has no word form", rule, k)
			}
		}
	}
}

// TestWithOverrides: edits go into a copy; the input pack is unchanged and shares no list.
func TestWithOverrides(t *testing.T) {
	p := core(t)
	before := slices.Clone(p[pathRule].Params["path"])
	ovs := []config.Override{
		ovr(pathRule, "medium", edit("path", []string{"route"}, []string{"path"})),
		ovr(strRule, "", edit("exec", []string{"args"}, nil)),
		ovr(urlRule, "", edit("url", []string{"address"}, nil)),
	}
	if err := CheckOverrides(p, ovs); err != nil {
		t.Fatal(err)
	}
	q := WithOverrides(p, ovs)
	if got := p[pathRule].Params["path"]; !reflect.DeepEqual(got, before) {
		t.Errorf("input pack changed: %v", got)
	}
	got := q[pathRule].Params["path"]
	if slices.Contains(got, "path") || !slices.Contains(got, "route") || !slices.Contains(got, "file") {
		t.Errorf("edited path list = %v", got)
	}
	if !slices.Contains(q[strRule].Params["exec"], "arg") {
		t.Errorf("args not stored as arg: %v", q[strRule].Params["exec"])
	}
	if !slices.Contains(q[urlRule].Params["url"], stem) {
		t.Errorf("address not stored as its stripped stem: %v", q[urlRule].Params["url"])
	}
	q[pathRule].Params["file-check"] = nil
	if _, leaked := p[pathRule].Params["file-check"]; leaked {
		t.Error("the copy shares its Params map with the input")
	}
}

// TestUsableOverrides (D1): on the base commit, each override keeps the parts the pack can still
// apply; a stale part is skipped and reported, and an override left with nothing is dropped.
func TestUsableOverrides(t *testing.T) {
	p := core(t)
	ovs := []config.Override{
		ovr("MCP02.schema.renamed", "low", nil), // whole override stale
		ovr(pathRule, "high", map[string]config.ParamEdit{ // cap no longer below the ceiling
			"path": {Add: []string{"file", "route"}, Remove: []string{"nope"}},
			"gone": {Add: []string{"x"}},
		}),
		ovr(urlRule, "medium", nil), // hollow once the cap is skipped
		ovr(sensRule, "", edit("paths", []string{"/.corp-key"}, nil)),
	}
	kept, skipped := UsableOverrides(p, ovs)
	want := []config.Override{
		ovr(pathRule, "", edit("path", []string{"route"}, nil)),
		ovr(sensRule, "", edit("paths", []string{"/.corp-key"}, nil)),
	}
	if !reflect.DeepEqual(kept, want) {
		t.Errorf("kept = %#v\nwant %#v", kept, want)
	}
	if len(skipped) != 6 {
		t.Errorf("skipped %d parts, want 6: %q", len(skipped), skipped)
	}
	for _, s := range skipped {
		if !strings.HasPrefix(s, "MCP02.schema.") {
			t.Errorf("skip note does not start with the rule: %q", s)
		}
	}
	if err := CheckOverrides(p, kept); err != nil {
		t.Errorf("kept overrides do not pass the check: %v", err)
	}
	if k, s := UsableOverrides(p, want); !reflect.DeepEqual(k, want) || s != nil {
		t.Errorf("clean overrides changed: %v %v", k, s)
	}
}

// TestCeiling: no fixture finding of a rule is above its ceiling, so a cap below the ceiling
// always lowers something and a cap at it never would.
func TestCeiling(t *testing.T) {
	p := core(t)
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "rules", "*", "*", "expected.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	n := 0
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // G304: a testdata glob
		if err != nil {
			t.Fatal(err)
		}
		var exp []struct{ ID, Severity string }
		if err := json.Unmarshal(data, &exp); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, e := range exp {
			if _, ok := p[e.ID]; !ok {
				continue // GATE and surface-change records
			}
			s, err := ParseSeverity(e.Severity)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			n++
			if s > ceiling(p, e.ID) {
				t.Errorf("%s: %s at %s is above its ceiling %s", f, e.ID, s, ceiling(p, e.ID))
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d fixture findings checked", n)
	}
}

// TestStrip: Strip is the one the schema matcher uses (one plural s, more than two bytes).
func TestStrip(t *testing.T) {
	for in, want := range map[string]string{"paths": "path", "args": "arg", "address": stem, "os": "os", "is": "is", "file": "file", "ss": "ss"} {
		if got := Strip(in); got != want {
			t.Errorf("Strip(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCheckOverridesRuleWithoutParams: a pack rule that takes lists but sets none (the loader
// allows it) is edited without a panic.
func TestCheckOverridesRuleWithoutParams(t *testing.T) {
	p := Pack{pathRule: {ID: pathRule, Severity: High}}
	ovs := []config.Override{ovr(pathRule, "", edit("path", []string{"route"}, nil))}
	if err := CheckOverrides(p, ovs); err != nil {
		t.Fatal(err)
	}
	if got := WithOverrides(p, ovs)[pathRule].Params["path"]; !slices.Equal(got, []string{"route"}) {
		t.Errorf("path = %v", got)
	}
	if p[pathRule].Params != nil {
		t.Errorf("the input pack changed: %v", p[pathRule].Params)
	}
}

// TestUsableOverridesStemChain: on the base, only the word that matches nothing
// new is skipped; boss (matched as written) and bo (which also matches bos) are kept.
func TestUsableOverridesStemChain(t *testing.T) {
	kept, skipped := UsableOverrides(core(t), []config.Override{ovr(strRule, "", edit("imageContext", []string{"boss", "bos", "bo"}, nil))})
	if want := []config.Override{ovr(strRule, "", edit("imageContext", []string{"boss", "bo"}, nil))}; !reflect.DeepEqual(kept, want) {
		t.Errorf("kept = %#v\nwant %#v", kept, want)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "add bos ") {
		t.Errorf("skipped = %q, want only bos", skipped)
	}
}
