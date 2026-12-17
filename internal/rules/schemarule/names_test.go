package schemarule

import (
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/rules"
)

func corePack(t testing.TB) rules.Pack {
	t.Helper()
	p, err := rules.Core()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLastToken: the token classify reads, strip(rules.Tokens(name)[last]) ("" when there is none).
func TestLastToken(t *testing.T) {
	lastToken := func(name string) string {
		ts := rules.Tokens(name)
		if len(ts) == 0 {
			return ""
		}
		return strip(ts[len(ts)-1])
	}
	zw := string(rune(0x200b))
	for _, c := range []struct{ in, want string }{
		{"output_path", "path"},
		{"fileURL", "url"},
		{"URLPath", "path"},
		{"URLs", "url"},
		{"imageURLs", "url"},
		{"IDs", "id"},
		{"files", "file"},
		{"s", "s"},
		{"is", "is"},
		{"shellCommand", "command"},
		{"a-b.c9", "c"},
		{"", ""},
		{"__", ""},
		{"path" + zw, "path" + zw},
		{"Dir", "dir"},
	} {
		if got := lastToken(c.in); got != c.want {
			t.Errorf("lastToken(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestClassify(t *testing.T) {
	p := corePack(t)
	zw, bidi, nul := string(rune(0x200b)), string(rune(0x202e)), string([]byte{0})
	for _, c := range []struct {
		in   string
		want class
	}{
		{"output_path", classPath}, {"file_id", classNone}, {"folder_id", classNone},
		{"sort_dir", classNone}, {"order_dir", classNone}, {"dir", classPath},
		{"working_dir", classPath}, {"workingDir", classPath}, {"Dir", classPath},
		{"link_text", classNone}, {"country_code", classNone}, {"query", classNone},
		{"sql", classExec}, {"cmd", classExec}, {"shellCommand", classExec},
		{"fileURL", classURL}, {"URLPath", classPath}, {"uriTemplate", classNone},
		{"files", classPath}, {"paths", classPath}, {"profile", classNone}, {"s", classNone},
		{"URLs", classURL}, {"imageURLs", classURL}, {"IDs", classNone}, {"id", classNone},
		{"host", classNone}, {"hostname", classNone}, {"webhook", classURL}, // host never satisfies urlPattern
		// cli#68: run-what-you-name (container image, entrypoint). cli#21: image needs container
		// context (TestClassifyImageContext); with no tool name only the parameter name gives it.
		{"image", classNone}, {"images", classNone}, {"containerImage", classExec}, {"container_image", classExec},
		{"base64_image", classNone}, {"entrypoint", classExec}, {"Entrypoint", classExec}, {"entrypoints", classExec},
		{"imageURL", classURL}, {"image_path", classPath}, {"imagePath", classPath},
		{"image_id", classNone}, {"imageName", classNone}, {"image_base64", classNone},
		// Recorded recall gaps (SCHEMA.md): only the last token is read.
		{"entry_point", classNone}, {"entryPoint", classNone}, {"entryPoints", classNone}, {"imageTag", classNone}, {"imageRef", classNone},
		// cli#21: filename stays a path (path-unbounded caps it at MEDIUM [file-name]).
		{"filename", classPath}, {"filenames", classPath}, {"output_filename", classPath}, {"file", classPath}, {"filepath", classPath},
		{"file_name", classNone}, {"fileName", classNone}, {"dir_name", classNone}, {"cwd", classNone}, {"directories", classNone},
		{"path" + zw, classNone}, {"path" + bidi, classNone}, {"pa" + nul + "th", classNone},
		{strings.Repeat("a", 64<<10), classNone},
		{strings.Repeat("a_", 32<<10), classNone},
	} {
		n := c.in
		if len(n) > 20 {
			n = n[:20] + "..."
		}
		if got := classify(c.in, nil, p); got != c.want {
			t.Errorf("classify(%q) = %d, want %d", n, got, c.want)
		}
	}
	// path beats url beats exec.
	q := rules.Pack{
		"MCP02.schema.unconstrained-string": {Params: map[string][]string{"exec": {"x", "y"}}},
		"MCP02.schema.path-unbounded":       {Params: map[string][]string{"path": {"x"}}},
		"MCP02.schema.url-unbounded":        {Params: map[string][]string{"url": {"x", "y"}}},
	}
	if classify("x", nil, q) != classPath || classify("y", nil, q) != classURL {
		t.Error("precedence path > url > exec")
	}
}

// TestClassifyImageContext (cli#21): image is exec-like only when an earlier token of the
// parameter name, or a token of the tool name, is in imageContext; entrypoint needs none.
func TestClassifyImageContext(t *testing.T) {
	p := corePack(t)
	zw := string(rune(0x200b))
	for _, c := range []struct {
		name, tool string
		want       class
	}{
		{"containerImage", "", classExec}, {"container_image", "boot-device", classExec},
		{"dockerImage", "", classExec}, {"oci_image", "", classExec}, {"podImages", "", classExec},
		{"image", "docker_run", classExec}, {"image", "create_container", classExec},
		{"image", "createContainer", classExec}, {"image", "run-pod", classExec},
		{"image", "kube_apply", classExec}, {"image", "kubernetes_deploy", classExec},
		{"images", "list_containers", classExec}, {"image", "podman.run", classExec},
		{"image", "kubectl_run", classExec}, {"image", "compose_up", classExec}, {"image", "containerd_run", classExec},
		{"image", "nerdctl_run", classExec}, {"image", "helm_install", classExec},
		{"image", "k8s_run", classNone}, // digits split k8s into k, s: a recorded limit
		// image data and device images: no container token anywhere.
		{"image", "boot-device", classNone}, {"vvdImage", "boot-device", classNone},
		{"image", "edit_image", classNone}, {"base64_image", "ocr", classNone},
		{"input_image", "describe_photo", classNone}, {"image", "", classNone},
		// the context word must be its own token.
		{"image", "dockerimage", classNone}, {"image", "dock" + zw + "er_run", classNone},
		{"image", "dockers", classExec}, {"image", "pods", classExec},
		{"imageContainer", "", classNone}, // context after image is not context for it
		// entrypoint and the other classes ignore the tool name.
		{"entrypoint", "boot-device", classExec}, {"image_path", "docker_run", classPath},
		{"imageURL", "docker_run", classURL}, {"image_id", "docker_run", classNone},
		{"image", strings.Repeat("a", 64<<10), classNone},
		{"image", strings.Repeat("a_", 32<<10) + "docker", classExec},
	} {
		tl := c.tool
		if len(tl) > 20 {
			tl = tl[:20] + "..."
		}
		if got := classify(c.name, rules.Tokens(c.tool), p); got != c.want {
			t.Errorf("classify(%q) on tool %q = %d, want %d", c.name, tl, got, c.want)
		}
	}
	// A pack without imageContext never makes image exec-like.
	q := rules.Pack{
		"MCP02.schema.unconstrained-string": {Params: map[string][]string{"exec": {"image"}}},
		"MCP02.schema.path-unbounded":       {Params: map[string][]string{"path": {"path"}}},
		"MCP02.schema.url-unbounded":        {Params: map[string][]string{"url": {"url"}}},
	}
	if got := classify("containerImage", []string{"docker"}, q); got != classNone {
		t.Errorf("no imageContext: classify(containerImage) = %d, want none", got)
	}
	// image stays an exec token for the note guard: image_title is not a note.
	if isNote("image_title", p) {
		t.Error("image_title is a note")
	}
}

func TestNameAt(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"/properties/a/items/properties/b", "b"},
		{"/properties/files/items", "files"},
		{"/properties/properties", "properties"},
		{"/properties/a~1b", "a/b"},
		{"/properties/a~01b", "a~1b"},
		{"/anyOf/0/properties/x/anyOf/1", "x"},
		{"/properties/t/items/0", "t"},
		{"/properties/t/items/1/properties/u", "u"},
		{"/properties/t/prefixItems/0", "t"},
		{"/properties/t/then/properties/u/else", "u"},
		{"/properties/t/contains", "t"},
		{"/properties/t/additionalProperties", "t"},
		{"/properties/t/patternProperties/x", "t"},
		{"/properties/a/dependencies/properties/properties/b", "b"},
		{"/properties/a/dependencies/items", "a"},
		{"/items", ""},
		{"/properties", ""},
		{"", ""},
	} {
		if got := nameAt(c.in); got != c.want {
			t.Errorf("nameAt(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestClassifyJSONPath (cli#99): a camelCase json+path name (one word in the raw name, no
// separator) is a JSONPath expression, not a file path; with a separator, or any other json
// name, it stays a path.
func TestClassifyJSONPath(t *testing.T) {
	p := corePack(t)
	for _, c := range []struct {
		in   string
		want class
	}{
		{"jsonPath", classNone}, {"JSONPath", classNone}, {"JsonPath", classNone}, {"jsonPaths", classNone},
		{"json_path", classPath}, {"json-path", classPath}, {"json.path", classPath},
		{"json path", classNone}, // a space is not a token separator: one token, never a class
		{"json_file", classPath}, {"jsonFile", classPath},
		{"json_dir", classNone}, // dir needs a dirQualifiers token before it; json is not one (unchanged)
		{"path", classPath}, {"file_path", classPath}, {"json_file_path", classPath},
		// only the bare two-token name is the JSONPath idiom; a prefixed one
		// (packageJsonPath: the path to package.json) is a file path.
		{"inputJsonPath", classPath}, {"packageJsonPath", classPath}, {"configJsonPath", classPath},
		{"jsonPathUrl", classURL},
		// fix round 1: digits split tokens, so a digit is a separator here too.
		{"json2path", classPath}, {"json2Path", classPath},
	} {
		if got := classify(c.in, nil, p); got != c.want {
			t.Errorf("classify(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

// TestCorePackTokens: only the embedded core pack is loaded in v0.1, so this pins
// what schemarule reads from it: every list it matches is present and non-empty, and no value is
// a plural that strip would turn into something else (matching strips the name's token, never
// the list's, so such a value could never match).
func TestCorePackTokens(t *testing.T) {
	p := corePack(t)
	for _, c := range []struct{ rule, key string }{
		{UnconstrainedString, "exec"}, {UnconstrainedString, "note"},
		{PathUnbounded, "path"}, {PathUnbounded, "dirQualifiers"}, {URLUnbounded, "url"},
		{UnconstrainedString, "imageContext"},
		{PathUnbounded, "inDocument"}, // cli#21, B23
	} {
		vs := p[c.rule].Params[c.key]
		if len(vs) == 0 {
			t.Errorf("%s params.%s is missing or empty", c.rule, c.key)
		}
		for _, v := range vs {
			// imageContext matches the raw token too, so kubernetes may keep its s.
			if strip(v) != v && c.key != "imageContext" {
				t.Errorf("%s params.%s: %q can never match (matching strips a trailing s)", c.rule, c.key, v)
			}
		}
	}
}
