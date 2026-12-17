package schemarule

import (
	"bytes"
	"cmp"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const (
	idU  = "MCP02.schema.unconstrained-string"
	idP  = "MCP02.schema.path-unbounded"
	idL  = "MCP02.schema.url-unbounded"
	idA  = "MCP02.schema.additional-properties"
	idNA = "MCP02.schema.not-analyzable"
	idW  = "MCP02.schema.widened"
)

// fnd is the part of a finding the tests compare.
type fnd struct{ ID, Sev, Detail, Pointer string }

func parse(t testing.TB, s string) any {
	t.Helper()
	v, err := canon.Parse([]byte(s))
	if err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return v
}

func file(t testing.TB, role, view string, tools ...string) *surface.File {
	t.Helper()
	f := &surface.File{Role: role, View: view}
	for _, s := range tools {
		f.Tools = append(f.Tools, parse(t, s))
	}
	return f
}

func summarize(fs []report.Finding) []fnd {
	out := []fnd{}
	for _, f := range fs {
		out = append(out, fnd{f.ID, f.Severity.String(), f.Detail, f.Location.Pointer})
	}
	slices.SortFunc(out, func(a, b fnd) int { return cmp.Or(cmp.Compare(a.Pointer, b.Pointer), cmp.Compare(a.ID, b.ID)) })
	return out
}

func checkFiles(t testing.TB, in rules.Input) []report.Finding {
	t.Helper()
	fs, err := Check(in, corePack(t))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// checkTools runs Check on one viewer file holding tools.
func checkTools(t testing.TB, tools ...string) []fnd {
	t.Helper()
	return summarize(checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...)}}}))
}

// tool is a tool t with the given inputSchema.
func tool(schema string) string { return `{"name":"t","inputSchema":` + schema + `}` }

// closed is a closed object schema with props.
func closed(props string) string {
	return `{"type":"object","additionalProperties":false,"properties":{` + props + `}}`
}

const root = "viewer/t#/inputSchema"

func g(id, sev, detail, path string) fnd { return fnd{id, sev, detail, root + path} }

// named is a tool called name with the given inputSchema; gt is g for it.
func named(name, schema string) string {
	return `{"name":"` + name + `","inputSchema":` + schema + `}`
}

func gt(tool, id, sev, detail, path string) fnd {
	return fnd{id, sev, detail, "viewer/" + tool + "#/inputSchema" + path}
}

func TestStatic(t *testing.T) {
	destructive := func(schema string) string {
		return `{"name":"t","annotations":{"destructiveHint":true},"inputSchema":` + schema + `}`
	}
	uHigh := func(path string) fnd { return g(idU, "high", "exec-name", path) }
	cases := []struct {
		name string
		tool string
		want []fnd
	}{
		// unconstrained-string
		{"exec string", tool(closed(`"cmd":{"type":"string"}`)), []fnd{uHigh("/properties/cmd")}},
		{"exec type array", tool(closed(`"command":{"type":["string","null"]}`)), []fnd{g(idU, "high", "exec-name", "/properties/command")}},
		{"exec typeless", tool(closed(`"cmd":{}`)), []fnd{uHigh("/properties/cmd")}},
		{"exec description only", tool(closed(`"cmd":{"description":"x","title":"Cmd"}`)), []fnd{uHigh("/properties/cmd")}},
		{"exec true", tool(closed(`"cmd":true`)), []fnd{uHigh("/properties/cmd")}},
		{"exec false", tool(closed(`"cmd":false`)), nil},
		{"exec items", tool(closed(`"cmds":{"type":"array","items":{"type":"string"}}`)), []fnd{uHigh("/properties/cmds/items")}},
		{"plain name info", tool(closed(`"note":{"type":"string"}`)), []fnd{g(idU, "info", "", "/properties/note")}},
		// cli#68: a container image or entrypoint is run-what-you-name.
		{"container image string", tool(closed(`"containerImage":{"type":"string"}`)), []fnd{uHigh("/properties/containerImage")}},
		// cli#21: a bare image needs a container word in the tool name; image data is INFO.
		{"image on a container tool", named("docker_run", closed(`"image":{"type":"string"}`)), []fnd{gt("docker_run", idU, "high", "exec-name", "/properties/image")}},
		{"image data", named("edit_photo", closed(`"image":{"type":"string"}`)), []fnd{gt("edit_photo", idU, "info", "", "/properties/image")}},
		{"device image on a destructive tool", `{"name":"boot-device","annotations":{"destructiveHint":true},"inputSchema":` + closed(`"vvdImage":{"type":"string"}`) + `}`,
			[]fnd{gt("boot-device", idU, "medium", "destructive-hint", "/properties/vvdImage")}},
		// cli#21: the surface cannot tell a file name the server writes from one it stores, so
		// path-unbounded on a filename is MEDIUM [file-name], whatever the bound's verdict.
		{"filename", tool(closed(`"filename":{"type":"string"}`)), []fnd{g(idP, "medium", "file-name", "/properties/filename")}},
		{"filename with maxLength", tool(closed(`"filename":{"type":"string","maxLength":255}`)), []fnd{g(idP, "medium", "file-name", "/properties/filename")}},
		{"filenames items", tool(closed(`"output_filenames":{"type":"array","items":{"type":"string"}}`)), []fnd{g(idP, "medium", "file-name", "/properties/output_filenames/items")}},
		{"filename on a destructive tool", destructive(closed(`"filename":{"type":"string"}`)), []fnd{g(idP, "medium", "file-name", "/properties/filename")}},
		// a pattern that admits a separator declares a path, so it stays HIGH.
		{"filename any absolute path", tool(closed(`"filename":{"type":"string","pattern":"^/[a-z/]+$"}`)), []fnd{g(idP, "high", "no-prefix", "/properties/filename")}},
		{"filename path pattern on a destructive tool", destructive(closed(`"output_filename":{"type":"string","pattern":"^(/[a-z]+)+$"}`)), []fnd{g(idP, "high", "no-prefix", "/properties/output_filename")}},
		// a parent property name gives image its container context.
		{"nested container image", named("create_deployment", closed(`"container":{"type":"object","additionalProperties":false,"properties":{"image":{"type":"string"}}}`)),
			[]fnd{gt("create_deployment", idU, "high", "exec-name", "/properties/container/properties/image")}},
		{"pod-spec containers image", named("apply", closed(`"containers":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"image":{"type":"string"}}}}`)),
			[]fnd{gt("apply", idU, "high", "exec-name", "/properties/containers/items/properties/image")}},
		{"nested image data", named("edit", closed(`"photo":{"type":"object","additionalProperties":false,"properties":{"image":{"type":"string"}}}`)),
			[]fnd{gt("edit", idU, "info", "", "/properties/photo/properties/image")}},
		{"filename pattern admitting dots", tool(closed(`"filename":{"type":"string","pattern":"^[a-z.]+$"}`)), []fnd{g(idP, "medium", "file-name", "/properties/filename")}},
		{"filename pattern", tool(closed(`"filename":{"type":"string","pattern":"^[a-z0-9_-]+$"}`)), nil},
		{"filename unanalysable pattern", tool(closed(`"filename":{"type":"string","pattern":"(?i)^[a-z]+$"}`)), []fnd{g(idNA, "high", "pattern-unanalysable", "/properties/filename")}},
		{"file still a path", tool(closed(`"file":{"type":"string"}`)), []fnd{g(idP, "high", "no-pattern", "/properties/file")}},
		{"entrypoint items", tool(closed(`"entrypoint":{"type":"array","items":{"type":"string"}}`)), []fnd{uHigh("/properties/entrypoint/items")}},
		{"image with pattern", named("docker_run", closed(`"image":{"type":"string","pattern":"^myorg/[a-z0-9:.-]+$"}`)), nil},
		// cli#99: a note field on a destructive tool is INFO note-field; other strings are MEDIUM.
		{"destructive tool", destructive(closed(`"reason":{"type":"string"}`)), []fnd{g(idU, "info", "note-field", "/properties/reason")}},
		{"destructive tool, not a note", destructive(closed(`"query":{"type":"string"}`)), []fnd{g(idU, "medium", "destructive-hint", "/properties/query")}},
		{"exec on destructive tool", destructive(closed(`"cmd":{"type":"string"}`)), []fnd{uHigh("/properties/cmd")}},
		{"destructiveHint as a string", `{"name":"t","annotations":{"destructiveHint":"true"},"inputSchema":` + closed(`"reason":{"type":"string"}`) + `}`,
			[]fnd{g(idU, "info", "", "/properties/reason")}},
		{"maxLength", tool(closed(`"cmd":{"type":"string","maxLength":64}`)), nil},
		{"format", tool(closed(`"cmd":{"type":"string","format":"hostname"}`)), nil},
		{"const", tool(closed(`"cmd":{"type":"string","const":"ls"}`)), nil},
		{"enum", tool(closed(`"cmd":{"enum":["ls","pwd"]}`)), nil},
		{"pattern", tool(closed(`"cmd":{"type":"string","pattern":"^[a-z]+$"}`)), nil},
		{"titled enum oneOf", tool(closed(`"cmd":{"type":"string","oneOf":[{"const":"ls","title":"List"},{"const":"pwd","title":"Where"}]}`)), nil},
		{"allOf pattern", tool(closed(`"cmd":{"allOf":[{"type":"string"},{"pattern":"^[a-z]+$"}]}`)), nil},
		{"ref plus sibling maxLength", tool(`{"type":"object","additionalProperties":false,"properties":{"cmd":{"$ref":"#/$defs/S","maxLength":9}},"$defs":{"S":{"type":"string"}}}`), nil},
		{"anyOf every string branch constrained", tool(closed(`"cmd":{"anyOf":[{"type":"string","maxLength":10},{"type":"integer"}]}`)), nil},
		{"anyOf one string branch free", tool(closed(`"cmd":{"anyOf":[{"type":"string"},{"type":"string","maxLength":3}]}`)), []fnd{uHigh("/properties/cmd")}},
		{"integer", tool(closed(`"cmd":{"type":"integer"}`)), nil},
		{"allOf excludes string", tool(closed(`"cmd":{"type":"string","allOf":[{"type":"integer"}]}`)), nil},
		{"not only is not judged", tool(closed(`"cmd":{"not":{"type":"integer"}}`)), nil},
		{"typeless object keywords", tool(closed(`"cmd":{"properties":{"a":{"type":"integer"}}}`)), []fnd{g(idA, "info", "", "/properties/cmd")}},
		{"typeless array keywords", tool(closed(`"cmd":{"items":{"type":"integer"}}`)), nil},
		{"ref into an anyOf branch", tool(closed(`"a":{"anyOf":[{"type":"string"},{"type":"null"}],"maxLength":3},"cmd":{"$ref":"#/properties/a/anyOf/0"}`)),
			[]fnd{uHigh("/properties/cmd")}},

		// A2 rows
		{"allOf type and pattern on a path", tool(closed(`"path":{"allOf":[{"type":"string"},{"pattern":"^/srv/data/[a-z]+$"}]}`)), nil},
		{"oneOf of required on a destructive tool", destructive(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"},"b":{"type":"integer"}},"oneOf":[{"required":["a"]},{"required":["b"]}]}`), nil},
		{"dependentSchemas branch", destructive(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"}},"dependentSchemas":{"a":{"required":["b"]}}}`), nil},
		{"dependencies branch", destructive(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"}},"dependencies":{"a":{"required":["b"]},"c":["a"]}}`), nil},
		{"additionalProperties empty", tool(`{"type":"object","properties":{"n":{"type":"integer"}},"additionalProperties":{}}`), []fnd{g(idA, "info", "", "")}},
		{"additionalProperties true", tool(`{"type":"object","properties":{"n":{"type":"integer"}},"additionalProperties":true}`), []fnd{g(idA, "info", "", "")}},
		{"additionalProperties string", tool(`{"type":"object","additionalProperties":{"type":"string"}}`),
			[]fnd{g(idA, "info", "", ""), g(idU, "info", "", "/additionalProperties")}},
		{"unevaluatedProperties false", tool(`{"type":"object","properties":{"n":{"type":"integer"}},"unevaluatedProperties":false}`), nil},
		{"if then else folded", tool(`{"type":"object","additionalProperties":false,"properties":{"k":{"enum":["a","b"]}},"if":{"properties":{"k":{"const":"a"}}},"then":{"required":["k"]},"else":{"properties":{"z":{"type":"integer"}}}}`), nil},
		{"then constrains", tool(`{"type":"object","additionalProperties":false,"properties":{"cmd":{"type":"string","if":{"minLength":1},"then":{"maxLength":8},"else":{"maxLength":0}}}}`), nil},
		// Final review F8: then, else, dependentSchemas and dependencies are conditional.
		{"then alone does not constrain", tool(closed(`"cmd":{"type":"string","if":{"minLength":100},"then":{"maxLength":5}}`)), []fnd{uHigh("/properties/cmd")}},
		{"then integer alone leaves a string input", tool(closed(`"cmd":{"if":{"minLength":1},"then":{"type":"integer"}}`)), []fnd{uHigh("/properties/cmd")}},
		{"then and else, one unconstrained", tool(closed(`"cmd":{"type":"string","if":{"minLength":1},"then":{"maxLength":8},"else":{}}`)), []fnd{uHigh("/properties/cmd")}},
		{"then and else without if", tool(closed(`"cmd":{"type":"string","then":{"maxLength":8},"else":{"maxLength":0}}`)), []fnd{uHigh("/properties/cmd")}},
		{"then and else both integer", tool(closed(`"cmd":{"if":{"minLength":1},"then":{"type":"integer"},"else":{"type":"integer"}}`)), nil},
		{"dependentSchemas does not constrain a string", tool(closed(`"cmd":{"type":"string","dependentSchemas":{"a":{"maxLength":3}}}`)), []fnd{uHigh("/properties/cmd")}},
		{"dependencies does not constrain a string", tool(closed(`"cmd":{"type":"string","dependencies":{"a":{"maxLength":3}}}`)), []fnd{uHigh("/properties/cmd")}},
		{"then pattern does not bound a path", tool(closed(`"path":{"type":"string","if":{"minLength":1},"then":{"pattern":"^/srv/data/[a-z]+$"}}`)), []fnd{g(idP, "high", "no-pattern", "/properties/path")}},
		{"then and else patterns bound a path", tool(closed(`"path":{"type":"string","if":{"minLength":9},"then":{"pattern":"^/srv/data/[a-z]+$"},"else":{"pattern":"^/srv/tmp/[a-z]+$"}}`)), nil},
		{"conditional close is not closed", tool(`{"type":"object","properties":{"n":{"type":"integer"}},"if":{"required":["n"]},"then":{"additionalProperties":false}}`), []fnd{g(idA, "info", "", "")}},
		{"two conditionals at one path", tool(`{"type":"object","additionalProperties":false,"properties":{"cmd":{"$ref":"#/$defs/C","if":{"minLength":1},"then":{"maxLength":3},"else":{"type":"integer"}}},"$defs":{"C":{"type":"string","if":{"maxLength":0},"then":{"type":"integer"},"else":{"maxLength":4}}}}`), []fnd{uHigh("/properties/cmd")}},
		{"pydantic object", tool(`{"properties":{"n":{"title":"N","type":"integer"}},"required":["n"],"title":"countArguments","type":"object"}`), []fnd{g(idA, "info", "", "")}},

		// A13: Optional[str]
		{"optional path bare", tool(closed(`"path":{"anyOf":[{"type":"string"},{"type":"null"}],"default":null,"title":"Path"}`)), []fnd{g(idP, "high", "no-pattern", "/properties/path")}},
		{"optional path tight", tool(closed(`"path":{"anyOf":[{"type":"string","pattern":"^/srv/data/[a-z]+$"},{"type":"null"}],"default":null}`)), nil},
		{"two patterns in a conjunction, one bounded", tool(closed(`"path":{"type":"string","pattern":"[a-z]","allOf":[{"pattern":"^/srv/data/[a-z]+$"}]}`)), nil},
		{"two unbounded patterns in a conjunction", tool(closed(`"path":{"type":"string","pattern":"[a-z]","allOf":[{"pattern":"^/srv/data/.*"}]}`)), []fnd{g(idNA, "high", "pattern-unanalysable", "/properties/path")}},
		{"one string branch unbounded", tool(closed(`"path":{"anyOf":[{"type":"string","pattern":"^/srv/data/[a-z]+$"},{"type":"string"}]}`)), []fnd{g(idP, "high", "no-pattern", "/properties/path")}},

		// path-unbounded
		{"path no pattern", tool(closed(`"path":{"type":"string"}`)), []fnd{g(idP, "high", "no-pattern", "/properties/path")}},
		{"path maxLength only", tool(closed(`"path":{"type":"string","maxLength":255}`)), []fnd{g(idP, "high", "no-pattern", "/properties/path")}},
		{"path dotdot", tool(closed(`"path":{"type":"string","pattern":"^/srv/data/.*"}`)), []fnd{g(idP, "high", "pattern-admits-dotdot", "/properties/path")}},
		{"path no prefix", tool(closed(`"output_path":{"type":"string","pattern":"[a-z]+"}`)), []fnd{g(idP, "high", "no-prefix", "/properties/output_path")}},
		{"path (?i)", tool(closed(`"path":{"type":"string","pattern":"(?i)^/srv/data/[a-z]+$"}`)), []fnd{g(idNA, "high", "pattern-unanalysable", "/properties/path")}},
		{"path idiom", tool(closed(`"path":{"type":"string","pattern":"^/srv/data/(?!.*\\.\\.)[a-z./]+$"}`)), nil},
		{"path tight recursive", tool(closed(`"path":{"type":"string","pattern":"^/srv/data/([a-z]+/)*[a-z]+$"}`)), nil},
		{"path ref plus sibling pattern", tool(`{"type":"object","additionalProperties":false,"properties":{"path":{"$ref":"#/$defs/S","pattern":"^/srv/data/[a-z]+$"}},"$defs":{"S":{"type":"string"}}}`), nil},
		{"path enum", tool(closed(`"path":{"type":"string","enum":["/etc/hosts"]}`)), nil},
		{"path items", tool(closed(`"files":{"type":"array","items":{"type":"string"}}`)), []fnd{g(idP, "high", "no-pattern", "/properties/files/items")}},
		{"path tuple items", tool(closed(`"files":{"type":"array","items":[{"type":"string"}]}`)), []fnd{g(idP, "high", "no-pattern", "/properties/files/items/0")}},
		{"path on destructive tool", destructive(closed(`"path":{"type":"string"}`)), []fnd{g(idP, "high", "no-pattern", "/properties/path")}},
		{"file name pattern", tool(closed(`"file":{"type":"string","pattern":"^[a-z0-9_-]+$"}`)), nil},
		{"file name pattern with an extension", tool(closed(`"file":{"type":"string","pattern":"^[\\w-]+\\.txt$"}`)), nil},
		{"file name pattern admitting dots", tool(closed(`"file":{"type":"string","pattern":"^[a-z.]+$"}`)), []fnd{g(idP, "high", "pattern-admits-dotdot", "/properties/file")}},
		{"any absolute path", tool(closed(`"path":{"type":"string","pattern":"^/[a-z/]+$"}`)), []fnd{g(idP, "high", "no-prefix", "/properties/path")}},
		{"path file URL root", tool(closed(`"path":{"type":"string","pattern":"^file:///[a-z/]+$"}`)), []fnd{g(idP, "high", "no-prefix", "/properties/path")}},
		{"path device root", tool(closed(`"path":{"type":"string","pattern":"^//\\?/[a-z/]+$"}`)), []fnd{g(idP, "high", "no-prefix", "/properties/path")}},
		{"path file URL dir", tool(closed(`"path":{"type":"string","pattern":"^file:///srv/data/[a-z]+$"}`)), nil},

		// url-unbounded
		{"url format only", tool(closed(`"url":{"type":"string","format":"uri"}`)), []fnd{g(idL, "medium", "no-pattern", "/properties/url")}},
		{"url no host", tool(closed(`"url":{"type":"string","pattern":"^https://"}`)), []fnd{g(idL, "medium", "no-host", "/properties/url")}},
		{"url host pinned", tool(closed(`"url":{"type":"string","pattern":"^https://api\\.example\\.com/"}`)), nil},
		{"host is plain text", tool(closed(`"host":{"type":"string"}`)), []fnd{g(idU, "info", "", "/properties/host")}},
		{"host with a hostname pattern", tool(closed(`"host":{"type":"string","pattern":"^[a-z0-9.-]+$"}`)), nil},

		// not-analyzable: walker errors, unfollowed refs, malformed keywords
		{"anchor ref", tool(closed(`"cmd":{"$ref":"#anchor"}`)), []fnd{g(idNA, "high", "ref-unfollowed", "/properties/cmd")}},
		{"remote ref", tool(closed(`"x":{"$ref":"https://example.com/s.json"}`)), []fnd{g(idNA, "high", "ref-unfollowed", "/properties/x")}},
		{"anchor ref in a branch", tool(closed(`"cmd":{"anyOf":[{"$ref":"#a"},{"type":"null"}]}`)), []fnd{g(idNA, "high", "ref-unfollowed", "/properties/cmd")}},
		{"bad ref", tool(closed(`"cmd":{"$ref":"#/nope"}`)), []fnd{g(idNA, "high", "bad-ref", "")}},
		{"type 5", tool(closed(`"x":{"type":5}`)), []fnd{g(idNA, "high", "bad-type", "/properties/x")}},
		{"type with a number", tool(closed(`"x":{"type":["string",3]}`)), []fnd{g(idNA, "high", "bad-type", "/properties/x")}},
		{"properties array", tool(`{"type":"object","properties":[]}`), []fnd{g(idNA, "high", "bad-schema", "")}},
		{"property value a number", tool(closed(`"x":5`)), []fnd{g(idNA, "high", "bad-schema", "/properties/x")}},
		{"pattern a number", tool(closed(`"path":{"type":"string","pattern":5}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/path")}},
		{"enum a string", tool(closed(`"cmd":{"type":"string","enum":"ls"}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/cmd")}},
		{"allOf an object", tool(closed(`"cmd":{"type":"string","allOf":{"pattern":"x"}}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/cmd")}},
		{"malformed in an allOf branch", tool(closed(`"cmd":{"type":"string","allOf":[{"pattern":5}]}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/cmd")}},
		{"required not strings", tool(`{"type":"object","additionalProperties":false,"required":[1]}`), []fnd{g(idNA, "high", "bad-schema", "")}},
		{"items a number", tool(closed(`"a":{"type":"array","items":3}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/a")}},
		{"maxLength a string", tool(closed(`"cmd":{"type":"string","maxLength":"9"}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/cmd")}},
		{"dependencies value a number", tool(`{"type":"object","additionalProperties":false,"dependencies":{"a":5}}`), []fnd{g(idNA, "high", "bad-schema", "")}},
		{"empty anyOf", tool(closed(`"cmd":{"anyOf":[]}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/cmd")}},
		{"ref not a string", tool(closed(`"cmd":{"type":"string","$ref":7}`)), []fnd{g(idNA, "high", "bad-schema", "/properties/cmd")}},
		{"inputSchema a string", tool(`"x"`), []fnd{g(idNA, "high", "bad-schema", "")}},
		{"inputSchema true", tool(`true`), []fnd{g(idNA, "high", "bad-schema", "")}},
		{"inputSchema missing", `{"name":"t"}`, nil},
		{"walker error keeps only not-analyzable", tool(closed(`"a":{"type":"string"},"cmd":{"type":"string"},"x":{"type":5},"z":{"$ref":"#/nope"}`)),
			[]fnd{g(idNA, "high", "bad-ref", ""), g(idNA, "high", "bad-type", "/properties/x")}},
		{"walker error hides a path finding", tool(closed(`"path":{"type":"string"},"z":{"$ref":"#/nope"}`)),
			[]fnd{g(idNA, "high", "bad-ref", "")}},
		{"walker error: an open path is not judged", tool(closed(`"cmd":{"type":"string","allOf":[{"$ref":"#/nope"},{"maxLength":5}]}`)),
			[]fnd{g(idNA, "high", "bad-ref", "")}},

		// type unions and empty negations
		{"object or null", tool(closed(`"o":{"anyOf":[{"type":"object"},{"type":"null"}]}`)), []fnd{g(idA, "info", "", "/properties/o")}},
		{"object or null by ref", tool(`{"type":"object","additionalProperties":false,"properties":{"o":{"$ref":"#/$defs/O"}},"$defs":{"O":{"oneOf":[{"type":"object"},{"type":"null"}]}}}`),
			[]fnd{g(idA, "info", "", "/properties/o")}},
		{"object branch with more keys", tool(closed(`"o":{"anyOf":[{"type":"object","additionalProperties":false},{"type":"null"}]}`)), nil},
		{"not empty in a path anyOf", tool(closed(`"path":{"anyOf":[{"not":{}},{"type":"string","pattern":"^/srv/data/[a-z]+$"}]}`)), nil},
		{"not true in a path anyOf", tool(closed(`"path":{"anyOf":[{"not":true},{"type":"string","pattern":"^/srv/data/[a-z]+$"}]}`)), nil},
		{"not empty alone", tool(closed(`"cmd":{"not":{}}`)), nil},
		{"not empty beside a free string", tool(closed(`"cmd":{"anyOf":[{"not":{}},{"type":"string"}]}`)), []fnd{uHigh("/properties/cmd")}},

		// precedence
		{"type string or object", tool(closed(`"x":{"type":["string","object"]}`)), []fnd{g(idU, "info", "", "/properties/x")}},
		{"exec and path name", destructive(closed(`"cmd_path":{"type":"string"}`)), []fnd{g(idP, "high", "no-pattern", "/properties/cmd_path")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := checkTools(t, c.tool)
			want := c.want
			if want == nil {
				want = []fnd{}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestWalkerErrorDetails: each walker error maps to its detail at the tool pointer.
func TestWalkerErrorDetails(t *testing.T) {
	var chain []string
	for i := 0; i < 16; i++ {
		chain = append(chain, fmt.Sprintf(`"d%d":{"$ref":"#/$defs/d%d"}`, i, i+1))
	}
	chain = append(chain, `"d16":{"type":"string"}`)
	deep := `{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/d0"}},"$defs":{` + strings.Join(chain, ",") + `}}`
	props := make([]string, 20)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%d":{"$ref":"#/$defs/big"}`, i)
	}
	wide := `{"type":"object","additionalProperties":false,"properties":{` + strings.Join(props, ",") +
		`},"$defs":{"big":{"type":"string","maxLength":1,"description":"` + strings.Repeat("x", 100<<10) + `"}}}`
	for _, c := range []struct{ name, schema, detail string }{
		{"depth", deep, "ref-depth"},
		{"expanded", wide, "expanded-too-large"},
		{"bad ref", closed(`"a":{"$ref":"#/$defs/missing"}`), "bad-ref"},
		{"ref to a number", `{"type":"object","additionalProperties":false,"properties":{"a":{"$ref":"#/$defs/n"}},"$defs":{"n":5}}`, "bad-ref"},
		{"bad escape", closed(`"a":{"$ref":"#/$defs/~2"}`), "bad-ref"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := checkTools(t, tool(c.schema))
			want := []fnd{g(idNA, "high", c.detail, "")}
			if !slices.Equal(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestPrecedenceOnePerPointer(t *testing.T) {
	// cmd_path is path-like (path beats exec); on a destructive tool it is also an unconstrained
	// HIGH string. Only path-unbounded is kept.
	got := checkTools(t, `{"name":"t","annotations":{"destructiveHint":true},"inputSchema":`+closed(`"cmd_path":{"type":"string"}`)+`}`)
	if want := []fnd{g(idP, "high", "no-pattern", "/properties/cmd_path")}; !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// The same pointer in another tool or role is a different pointer.
	two := checkTools(t, tool(closed(`"path":{"type":"string"}`)), strings.Replace(tool(closed(`"path":{"type":"string"}`)), `"t"`, `"u"`, 1))
	if len(two) != 2 {
		t.Fatalf("two tools: %+v", two)
	}
}

func TestPrecedenceTotal(t *testing.T) {
	p := corePack(t)
	at := func(id string, sev rules.Severity, ptr string) report.Finding {
		f := report.FromRule(p[id], report.Loc(1, ptr), "t")
		f.Severity = sev
		return f
	}
	for _, c := range []struct {
		name string
		in   []report.Finding
		want string
		sev  rules.Severity
	}{
		{"root: additional, widened, not-analyzable", []report.Finding{at(idA, rules.Info, "r"), at(idNA, rules.High, "r"), at(idW, rules.High, "r")}, idW, rules.High},
		{"unprovable widened yields to a HIGH static", []report.Finding{at(idW, rules.Medium, "r"), at(idP, rules.High, "r")}, idP, rules.High},
		{"unprovable widened yields to not-analyzable", []report.Finding{at(idNA, rules.High, "r"), at(idW, rules.Medium, "r")}, idNA, rules.High},
		{"unprovable widened yields to a HIGH unconstrained", []report.Finding{at(idW, rules.Medium, "r"), at(idU, rules.High, "r")}, idU, rules.High},
		{"unprovable widened beats info", []report.Finding{at(idU, rules.Info, "r"), at(idA, rules.Info, "r"), at(idW, rules.Medium, "r")}, idW, rules.Medium},
		{"not-analyzable beats path", []report.Finding{at(idP, rules.High, "r"), at(idNA, rules.High, "r")}, idNA, rules.High},
		{"url beats unconstrained", []report.Finding{at(idU, rules.Medium, "r"), at(idL, rules.Medium, "r")}, idL, rules.Medium}, // cli#99: both MEDIUM
		{"unconstrained beats additional", []report.Finding{at(idA, rules.Info, "r"), at(idU, rules.Info, "r")}, idU, rules.Info},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := resolve(c.in)
			if len(out) != 1 || out[0].ID != c.want || out[0].Severity != c.sev {
				t.Fatalf("got %+v, want one %s %s", out, c.want, c.sev)
			}
		})
	}
	// Different pointers are kept, in their first order.
	out := resolve([]report.Finding{at(idA, rules.Info, "b"), at(idU, rules.Info, "a"), at(idNA, rules.High, "b")})
	if len(out) != 2 || out[0].ID != idNA || out[1].Location.Pointer != "a" {
		t.Fatalf("got %+v", out)
	}
}

func TestUseSitePointer(t *testing.T) {
	got := checkTools(t, tool(`{"type":"object","additionalProperties":false,
		"properties":{"path":{"$ref":"#/$defs/P"},"nested":{"$ref":"#/$defs/O"}},
		"$defs":{"P":{"type":"string"},"O":{"type":"object","additionalProperties":false,"properties":{"file":{"$ref":"#/$defs/P"}}}}}`))
	want := []fnd{g(idP, "high", "no-pattern", "/properties/nested/properties/file"), g(idP, "high", "no-pattern", "/properties/path")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	for _, f := range got {
		if strings.Contains(f.Pointer, "$defs") {
			t.Fatalf("finding at a $defs pointer: %+v", f)
		}
	}
}

func TestScopeAndViews(t *testing.T) {
	schema := tool(closed(`"cmd":{"type":"string"}`))
	set := &surface.Set{Files: []*surface.File{
		file(t, "viewer", "default", schema),
		file(t, "admin", "full", schema),
	}}
	fs := checkFiles(t, rules.Input{Run: set, Scope: []string{"admin"}})
	got := summarize(fs)
	want := []fnd{{idU, "high", "exec-name", "admin@full/t#/inputSchema/properties/cmd"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if fs[0].Tool != "t" || fs[0].Location.File != "fastassert.lock" || fs[0].Location.Line != 0 {
		t.Fatalf("finding %+v", fs[0])
	}
	if fs := checkFiles(t, rules.Input{Run: set, Scope: []string{}}); len(fs) != 0 {
		t.Fatalf("empty scope gave %+v", fs)
	}
	if fs := checkFiles(t, rules.Input{}); len(fs) != 0 {
		t.Fatalf("no run gave %+v", fs)
	}
}

func TestMissingRule(t *testing.T) {
	p := corePack(t)
	for _, id := range []string{idU, idP, idL, idA, idNA, idW} {
		q := rules.Pack{}
		for k, v := range p {
			if k != id {
				q[k] = v
			}
		}
		if _, err := Check(rules.Input{}, q); err == nil || !strings.Contains(err.Error(), id) {
			t.Errorf("without %s: %v", id, err)
		}
	}
}

// Real SDK output for read_file(path), hand-copied: Zod v3 (zod-to-json-schema), Zod v4
// (z.toJSONSchema) and Pydantic v2 (FastMCP), each bare and with a pattern.
func TestRealSDKShapes(t *testing.T) {
	const tight = `"^/srv/data/(?!.*\\.\\.)[a-zA-Z0-9_./-]+$"`
	for _, c := range []struct {
		name, schema string
		want         int
	}{
		{"zod3", `{"type":"object","properties":{"path":{"type":"string","description":"File to read"}},"required":["path"],"additionalProperties":false,"$schema":"http://json-schema.org/draft-07/schema#"}`, 1},
		{"zod3 pattern", `{"type":"object","properties":{"path":{"type":"string","pattern":` + tight + `,"description":"File to read"}},"required":["path"],"additionalProperties":false,"$schema":"http://json-schema.org/draft-07/schema#"}`, 0},
		{"zod4", `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`, 1},
		{"zod4 pattern", `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"path":{"type":"string","pattern":` + tight + `}},"required":["path"],"additionalProperties":false}`, 0},
		{"zod3 optional", `{"type":"object","properties":{"path":{"type":"string"},"encoding":{"type":"string","enum":["utf8","base64"]}},"required":[],"additionalProperties":false,"$schema":"http://json-schema.org/draft-07/schema#"}`, 1},
		{"pydantic", `{"properties":{"path":{"title":"Path","type":"string"}},"required":["path"],"title":"read_fileArguments","type":"object"}`, 1},
		{"pydantic pattern", `{"properties":{"path":{"pattern":` + tight + `,"title":"Path","type":"string"}},"required":["path"],"title":"read_fileArguments","type":"object"}`, 0},
		{"pydantic Optional[str]", `{"properties":{"path":{"anyOf":[{"type":"string"},{"type":"null"}],"default":null,"title":"Path"}},"title":"read_fileArguments","type":"object"}`, 1},
		{"pydantic Optional[str] pattern", `{"properties":{"path":{"anyOf":[{"pattern":` + tight + `,"type":"string"},{"type":"null"}],"default":null,"title":"Path"}},"title":"read_fileArguments","type":"object"}`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs := checkTools(t, `{"name":"read_file","inputSchema":`+c.schema+`}`)
			n := 0
			for _, f := range fs {
				switch {
				case f.ID == idP && f.Pointer == "viewer/read_file#/inputSchema/properties/path" && f.Detail == "no-pattern":
					n++
				case f.Sev == "high":
					t.Errorf("extra HIGH %+v", f)
				}
			}
			if n != c.want {
				t.Fatalf("path-unbounded %d, want %d: %+v", n, c.want, fs)
			}
		})
	}
}

// bomb is a small schema whose $refs fan out past canon.MaxExpandedBytes: each $defs level
// refers to the next one twice.
// levels is the number of referring levels, d0 to d<levels-1>.
func bomb(name string, levels int) string {
	var defs []string
	for i := 0; i < levels; i++ {
		defs = append(defs, fmt.Sprintf(`"d%d":{"properties":{"a":{"$ref":"#/$defs/d%d"},"b":{"$ref":"#/$defs/d%d"}}}`, i, i+1, i+1))
	}
	defs = append(defs, fmt.Sprintf(`"d%d":{"type":"integer"}`, levels))
	return `{"name":"` + name + `","inputSchema":{"type":"object","additionalProperties":false,"properties":{"x":{"$ref":"#/$defs/d0"}},"$defs":{` + strings.Join(defs, ",") + `}}}`
}

// TestHostileManyRefs: 5,000 tools whose $refs fan out. Bombs past 1 MiB give
// expanded-too-large for the first tools and check-budget once the 32 MiB budget of the
// (role, view) is spent. A bomb just under 1 MiB (d0-d13) is walked and judged in full, which
// is the costliest per byte: its tools give capped INFO findings until the budget is spent.
// Nothing hangs; the time and allocation bounds are loose.
func TestHostileManyRefs(t *testing.T) {
	for _, c := range []struct {
		levels   int    // referring levels; the $defs are d0 to d<levels>
		maxAlloc uint64 // >= 5x the measured TotalAlloc
	}{
		// Measured 2026-11-11 (M-series; -race and plain alike): see the report.
		{15, 4 << 30},
		{14, 4 << 30},
		{13, 12 << 30},
	} {
		t.Run(fmt.Sprintf("d0-d%d", c.levels), func(t *testing.T) {
			hostileManyRefs(t, c.levels, c.maxAlloc)
		})
	}
}

func hostileManyRefs(t *testing.T, levels int, maxAlloc uint64) {
	if n := len(bomb("t0000", levels)); n > 1500 {
		t.Fatalf("bomb is %d bytes, want about 1.4 KiB", n)
	}
	// One tool's charge, measured with the walker itself.
	b := &canon.Budget{Left: 1 << 40}
	one := parse(t, bomb("t", levels)).(map[string]any)["inputSchema"]
	_, werr := canon.WalkInstances(one, b, func(string, any) error { return nil })
	charge := 1<<40 - b.Left

	tools := make([]string, 5000)
	for i := range tools {
		tools[i] = bomb(fmt.Sprintf("t%04d", i), levels)
	}
	f := file(t, "viewer", "default", tools...)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	fs := checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{f}}})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc

	// Each tool has at most one not-analyzable (at its root); every other finding is INFO.
	detail := map[string]string{}
	others := map[string]int{}
	for _, f := range fs {
		switch {
		case f.ID == idNA && f.Location.Pointer == "viewer/"+f.Tool+"#/inputSchema":
			if _, dup := detail[f.Tool]; dup {
				t.Fatalf("two root findings for %s", f.Tool)
			}
			detail[f.Tool] = f.Detail
		case f.Severity == rules.Info:
			others[f.Tool]++
		default:
			t.Fatalf("unexpected finding %+v", f)
		}
	}
	// A prefix of tools is walked in full (expanded-too-large past 1 MiB, else judged with at
	// most 64 findings plus findings-capped per rule); every later tool is check-budget.
	walked := 0
	for i := 0; i < 5000; i++ {
		name := fmt.Sprintf("t%04d", i)
		d, n := detail[name], others[name]
		switch {
		case walked == i && werr != nil && d == "expanded-too-large" && n == 0:
			walked++
		case walked == i && werr == nil && d == "" && n > 0 && n <= 5*(maxPerTool+1):
			walked++
		case d == "check-budget" && n == 0 && walked > 0:
		default:
			t.Fatalf("tool %d: detail %q, %d other findings, after %d walked", i, d, n, walked)
		}
	}
	if full := (32 << 20) / charge; werr != nil && (walked < full-1 || walked > full+1) {
		t.Fatalf("%d tools expanded-too-large, want %d±1 (charge %d)", walked, full, charge)
	}
	if walked == 5000 {
		t.Fatal("the budget was never spent")
	}
	if alloc > maxAlloc {
		t.Fatalf("Check allocated %d MiB, bound %d MiB", alloc>>20, maxAlloc>>20)
	}
	// Under 15 s with -race on an M-series laptop for the costliest variant (see the report).
	// The bound is generous (Linux CI runners are slower); the assertions above are the test.
	if elapsed > 120*time.Second {
		t.Fatalf("Check took %v", elapsed)
	}
	t.Logf("5,000 bombs: %v, %d MiB allocated, %d findings, %d tools walked, charge %d bytes, walk error %v", elapsed, alloc>>20, len(fs), walked, charge, werr != nil)
}

// TestHostileManyProperties: one tool with 5,000 free-text properties gives 64 findings and one
// findings-capped at the tool root.
func TestHostileManyProperties(t *testing.T) {
	props := make([]string, 5000)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%d":{"type":"string"}`, i)
	}
	start := time.Now()
	got := checkTools(t, tool(closed(strings.Join(props, ","))))
	if len(got) != maxPerTool+1 {
		t.Fatalf("%d findings, want %d", len(got), maxPerTool+1)
	}
	for _, f := range got {
		if f.ID != idU || f.Sev != "info" {
			t.Fatalf("finding %+v", f)
		}
	}
	if got[0] != g(idU, "info", "findings-capped", "") {
		t.Fatalf("no findings-capped at the root: %+v", got[0])
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestHostileNames(t *testing.T) {
	names := []string{
		"a" + string(rune(0x1b)) + "[31mred",
		"line" + string(rune('\n')) + "break",
		"hash#tag",
		"a/b",
		"a~b",
		"zero" + string(rune(0x200b)) + "width",
		"bidi" + string(rune(0x202e)) + "txt",
		strings.Repeat("n", 64<<10),
	}
	m := map[string]any{}
	for _, n := range names {
		m[n] = map[string]any{"type": "string"}
	}
	toolMap := map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "properties": m}}
	in := rules.Input{Run: &surface.Set{Files: []*surface.File{{Role: "viewer", View: "default", Tools: []any{toolMap}}}}}
	fs := checkFiles(t, in)
	if len(fs) != len(names) {
		t.Fatalf("%d findings, want %d", len(fs), len(names))
	}
	ptrs := map[string]bool{}
	for _, f := range fs {
		ptrs[f.Location.Pointer] = true
	}
	for _, want := range []string{root + "/properties/a~1b", root + "/properties/a~0b", root + "/properties/hash#tag"} {
		if !ptrs[want] {
			t.Errorf("no finding at %q", want)
		}
	}
	var buf bytes.Buffer
	report.WriteText(&buf, fs, rules.High, true)
	for i, r := range buf.String() {
		if (r < 0x20 && r != '\n') || r == 0x7f || r == 0x200b || r == 0x202e {
			t.Fatalf("raw rune %U at byte %d of the text output", r, i)
		}
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		`{"type":"object","properties":{"cmd":{"type":"string"}}}`,
		`{"properties":{"path":{"anyOf":[{"type":"string","pattern":"^/srv/[a-z]+$"},{"type":"null"}]}}}`,
		`{"properties":{"url":{"$ref":"#/$defs/u"}},"$defs":{"u":{"type":"string","format":"uri"}}}`,
		`{"properties":{"x":{"$ref":"#/properties/x"}}}`,
		`{"allOf":[{"$ref":"#"}],"properties":{"a":{"type":5}}}`,
		`{"type":["string",3],"items":[true,false],"then":{"properties":{"file":{}}}}`,
		`"x"`, `true`, `null`, `[]`,
	} {
		f.Add([]byte(s), false)
	}
	// cli#99: a destructive tool with a note field, another string and a url.
	f.Add([]byte(`{"type":"object","properties":{"reason":{"type":"string"},"query":{"type":"string"},"url":{"type":"string"},"cmd":{}}}`), true)
	p := corePack(f)
	f.Fuzz(func(t *testing.T, data []byte, destructive bool) {
		v, err := canon.Parse(data)
		if err != nil {
			return
		}
		m := map[string]any{"name": "t", "inputSchema": v}
		if destructive {
			m["annotations"] = map[string]any{"destructiveHint": true}
		}
		fs, err := Check(rules.Input{Run: &surface.Set{Files: []*surface.File{{Role: "viewer", View: "default", Tools: []any{m}}}}}, p)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, f := range fs {
			r, ok := p[f.ID]
			if !ok {
				t.Fatalf("finding of a rule not in the pack: %+v", f)
			}
			if f.Detail != "" && !details[f.Detail] {
				t.Fatalf("detail %q is not in the closed set", f.Detail)
			}
			lowered := f.ID == idU && (f.Severity == rules.Info || (f.Severity == rules.Medium && destructive)) // cli#99
			if f.Severity > r.Severity || (f.Severity < r.Severity && !lowered) {
				t.Fatalf("severity %s of %s", f.Severity, f.ID)
			}
			if seen[f.Location.Pointer] {
				t.Fatalf("two findings at %q", f.Location.Pointer)
			}
			seen[f.Location.Pointer] = true
			if !strings.HasPrefix(f.Location.Pointer, root) || f.Tool != "t" {
				t.Fatalf("finding %+v", f)
			}
		}
	})
}

// TestFindingCap: past 64 findings of one rule a tool gets one findings-capped at its root, with
// the highest severity it dropped.
func TestFindingCap(t *testing.T) {
	var props []string
	for i := 0; i < maxPerTool; i++ {
		props = append(props, fmt.Sprintf(`"a%02d":{"type":"string"}`, i))
	}
	for i := 0; i < 6; i++ {
		props = append(props, fmt.Sprintf(`"z_cmd_%d":{"type":"string"}`, i))
	}
	got := checkTools(t, tool(closed(strings.Join(props, ","))))
	if len(got) != maxPerTool+1 || got[0] != g(idU, "high", "findings-capped", "") {
		t.Fatalf("%d findings, first %+v", len(got), got[0])
	}
	for _, f := range got[1:] {
		if f.Sev != "info" || !strings.Contains(f.Pointer, "/properties/a") {
			t.Fatalf("kept %+v", f)
		}
	}
}

// TestFindingBudget: a (role, view) keeps at most maxFindings (32,768) findings, so after them
// every later tool gets one findings-capped per rule at its root, at the
// severity it dropped (never a check-budget).
func TestFindingBudget(t *testing.T) {
	props := make([]string, maxPerTool)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%02d":{"type":"string"}`, i)
	}
	schema := closed(strings.Join(props, ","))
	full := maxFindings / maxPerTool // 512 tools
	tools := make([]string, full+3)
	for i := range tools {
		tools[i] = fmt.Sprintf(`{"name":"t%04d","inputSchema":%s}`, i, schema)
	}
	fs := checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...)}}})
	per := map[string][]report.Finding{}
	for _, f := range fs {
		per[f.Tool] = append(per[f.Tool], f)
	}
	for i := range tools {
		name := fmt.Sprintf("t%04d", i)
		got := per[name]
		if i < full {
			if len(got) != maxPerTool || got[0].ID != idU {
				t.Fatalf("tool %d: %d findings", i, len(got))
			}
			continue
		}
		f := got[0]
		if len(got) != 1 || f.ID != idU || f.Severity != rules.Info || f.Detail != "findings-capped" || f.Location.Pointer != "viewer/"+name+"#/inputSchema" {
			t.Fatalf("tool %d: %+v", i, got)
		}
	}
	// A new (role, view) gets a new budget.
	other := file(t, "admin", "default", tools[0])
	fs = checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...), other}}})
	n := 0
	for _, f := range fs {
		if strings.HasPrefix(f.Location.Pointer, "admin/") && f.ID == idU {
			n++
		}
	}
	if n != maxPerTool {
		t.Fatalf("admin got %d findings", n)
	}
}

// TestFindingChargeNoFalseHigh: a large honest server with only free text spends the finding
// allowance, and still gets no HIGH: the dropped findings surface as INFO findings-capped, and a
// later tool with a small $ref is still walked (findings never spend the $ref budget).
func TestFindingChargeNoFalseHigh(t *testing.T) {
	refTool := `{"name":"zref","inputSchema":{"type":"object","additionalProperties":false,"properties":{"mode":{"$ref":"#/$defs/E"}},"$defs":{"E":{"enum":["a","b"]}}}}`
	for _, c := range []struct{ tools, props int }{{5000, 7}, {5000, 8}, {2000, 20}} {
		t.Run(fmt.Sprintf("%dx%d", c.tools, c.props), func(t *testing.T) {
			props := make([]string, c.props)
			for i := range props {
				props[i] = fmt.Sprintf(`"note%d":{"type":"string"}`, i)
			}
			schema := closed(strings.Join(props, ","))
			tools := make([]string, c.tools)
			for i := range tools {
				tools[i] = fmt.Sprintf(`{"name":"t%04d","inputSchema":%s}`, i, schema)
			}
			tools = append(tools, refTool)
			fs := checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...)}}})
			capped := 0
			for _, f := range fs {
				if f.Severity != rules.Info || f.ID != idU || f.Tool == "zref" {
					t.Fatalf("finding %+v", f)
				}
				if f.Detail == "findings-capped" {
					capped++
				}
			}
			if capped == 0 {
				t.Fatal("the budget was never spent")
			}
		})
	}
	// A real HIGH dropped by the charge still surfaces as a HIGH findings-capped.
	props := make([]string, maxPerTool)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%02d":{"type":"string"}`, i)
	}
	tools := make([]string, maxFindings/maxPerTool)
	for i := range tools {
		tools[i] = fmt.Sprintf(`{"name":"t%04d","inputSchema":%s}`, i, closed(strings.Join(props, ",")))
	}
	tools = append(tools, `{"name":"z","inputSchema":`+closed(`"cmd":{"type":"string"},"note":{"type":"string"}`)+`}`)
	fs := checkFiles(t, rules.Input{Run: &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tools...)}}})
	var z []report.Finding
	for _, f := range fs {
		if f.Tool == "z" {
			z = append(z, f)
		}
	}
	if len(z) != 1 || z[0].ID != idU || z[0].Severity != rules.High || z[0].Detail != "findings-capped" || z[0].Location.Pointer != "viewer/z#/inputSchema" {
		t.Fatalf("tool z: %+v", z)
	}
}

// TestDetailsBoundCodes: the closed detail set holds <keyword>-relaxed and -removed for each of
// the 12 bound keywords, and nothing else beyond the 27 fixed codes.
func TestDetailsBoundCodes(t *testing.T) {
	for _, k := range []string{"minimum", "exclusiveMinimum", "maximum", "exclusiveMaximum", "minLength", "maxLength",
		"minItems", "maxItems", "minProperties", "maxProperties", "minContains", "maxContains"} {
		if !details[k+"-relaxed"] || !details[k+"-removed"] {
			t.Errorf("%s codes missing", k)
		}
	}
	if len(details) != 28+24 { // cli#83 added repeat-limit, cli#99 note-field, cli#21 file-name
		t.Errorf("%d detail codes", len(details))
	}
}

// TestFixesKeysAreDetails: every per-detail fix in the core pack is keyed by a detail code.
func TestFixesKeysAreDetails(t *testing.T) {
	n := 0
	for id, r := range corePack(t) {
		for k := range r.Fixes {
			n++
			if !details[k] {
				t.Errorf("%s: fixes key %q is not a detail code", id, k)
			}
		}
	}
	if n == 0 {
		t.Error("the core pack sets no per-detail fix")
	}
	if corePack(t)[PathUnbounded].Fixes[detailFileName] == "" {
		t.Error("path-unbounded has no file-name fix line (cli#21)")
	}
}
