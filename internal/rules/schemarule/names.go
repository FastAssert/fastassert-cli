// Package schemarule is the matcher of the schema family (MCP02.schema.*): rules about how
// tightly a tool's inputSchema constrains what an agent may send.
package schemarule

import (
	"slices"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// class is what a parameter name says about the value it takes.
type class int

const (
	classNone class = iota
	classExec
	classPath
	classURL
)

// strip drops one trailing plural s from a token of more than two bytes (rules.Strip, which
// overrides use to store their words the way this family matches them).
func strip(t string) string { return rules.Strip(t) }

// classify matches the last token of name exactly against the pack's lists: path beats url
// beats exec. "dir" counts as a path only when it is the whole name or follows a dirQualifiers
// token. A bare camelCase json+path name (jsonPath, JSONPath) is a JSONPath expression: no class.
// "image" is exec-like only with container context (cli#21): an earlier token of name, or one of
// ctx (the tool name's tokens and the parent property names' tokens), is in imageContext.
func classify(name string, ctx []string, p rules.Pack) class {
	ts := rules.Tokens(name)
	if len(ts) == 0 {
		return classNone
	}
	last := strip(ts[len(ts)-1])
	// shortcut: one fixed name shape (cli#99), not a pack param. json_path, json_file, jsonFile
	// and json2Path stay paths; only the separator-free camelCase spelling of exactly two tokens
	// is the JSONPath idiom (digits split tokens, so they count as separators). A prefixed name
	// (packageJsonPath, the path to package.json) stays a path.
	if last == "path" && len(ts) == 2 && ts[0] == "json" && !strings.ContainsAny(name, "_-.0123456789") {
		return classNone
	}
	pathRule := p[PathUnbounded].Params
	if slices.Contains(pathRule["path"], last) {
		if last != "dir" || len(ts) == 1 || slices.Contains(pathRule["dirQualifiers"], ts[len(ts)-2]) {
			return classPath
		}
	}
	if slices.Contains(p[URLUnbounded].Params["url"], last) {
		return classURL
	}
	if slices.Contains(p[UnconstrainedString].Params["exec"], last) {
		if last != "image" || imageContext(ts[:len(ts)-1], ctx, p) {
			return classExec
		}
	}
	return classNone
}

// qualifiedInDocument reports an in-document address by name (cli#21, B23): the last token is
// "path" (one plural s dropped) and the token right before it is in the pack's inDocument list,
// as dirQualifiers qualifies dir. object_path is a scene-graph path; object_file and
// object_output_path are not, nor is objective_path.
func qualifiedInDocument(name string, p rules.Pack) bool {
	ts := rules.Tokens(name)
	return len(ts) >= 2 && strip(ts[len(ts)-1]) == "path" &&
		slices.Contains(p[PathUnbounded].Params["inDocument"], ts[len(ts)-2])
}

// imageContext reports whether a token of name (the tokens before "image") or of tool is in the
// pack's imageContext list, as written or with one trailing s stripped (pods, kubernetes).
func imageContext(name, tool []string, p rules.Pack) bool {
	ctx := p[UnconstrainedString].Params["imageContext"]
	for _, ts := range [][]string{name, tool} {
		for _, t := range ts {
			if slices.Contains(ctx, t) || slices.Contains(ctx, strip(t)) {
				return true
			}
		}
	}
	return false
}

// lastToken is the last token of name with one plural s dropped ("" when there is none).
func lastToken(name string) string {
	ts := rules.Tokens(name)
	if len(ts) == 0 {
		return ""
	}
	return strip(ts[len(ts)-1])
}

// isFileName reports whether the last token of name is "filename" (cli#21).
func isFileName(name string) bool { return lastToken(name) == "filename" }

// isNote reports a free-text note field (cli#99): the last token of name is in the pack's note
// list and no earlier token is an exec, path or url token, so sql_description and file_title
// are not notes.
func isNote(name string, p rules.Pack) bool {
	ts := rules.Tokens(name)
	if len(ts) == 0 || !slices.Contains(p[UnconstrainedString].Params["note"], strip(ts[len(ts)-1])) {
		return false
	}
	lists := [][]string{p[UnconstrainedString].Params["exec"], p[PathUnbounded].Params["path"], p[URLUnbounded].Params["url"]}
	for _, t := range ts[:len(ts)-1] {
		t = strip(t)
		for _, l := range lists {
			if slices.Contains(l, t) {
				return false
			}
		}
	}
	return true
}

// parentNames is the tokens of every property name in a use-site path except the last one
// (containers in /properties/containers/items/properties/image), read like nameAt.
func parentNames(path string) []string {
	var names []string
	for _, s := range segments(path) {
		if s.kw == "properties" && s.arg {
			arg := path[strings.LastIndexByte(path[:s.end], '/')+1 : s.end]
			names = append(names, strings.ReplaceAll(strings.ReplaceAll(arg, "~1", "/"), "~0", "~"))
		}
	}
	var out []string
	for i := 0; i+1 < len(names); i++ {
		out = append(out, rules.Tokens(names[i])...)
	}
	return out
}

// nameAt is the property name in the last properties/<name> pair of a use-site path ("" when
// there is none), read by segments, with ~1 and ~0 unescaped.
func nameAt(path string) string {
	name := ""
	for _, s := range segments(path) {
		if s.kw == "properties" && s.arg {
			arg := path[strings.LastIndexByte(path[:s.end], '/')+1 : s.end]
			name = strings.ReplaceAll(strings.ReplaceAll(arg, "~1", "/"), "~0", "~")
		}
	}
	return name
}

func isIndex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
