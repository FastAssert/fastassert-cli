package config

import (
	"reflect"
	"strings"
	"testing"
)

// ov is a config with one overrides block, indented as written.
func ov(body string) string { return v1 + "overrides:\n" + body }

// TestOverridesValid (cli#117): a capped and a params-only override parse in file order, words as
// written (the pack checks and normalises them, not Parse).
func TestOverridesValid(t *testing.T) {
	c := parseOK(t, ov(`  - rule: MCP02.schema.url-unbounded
    severity: low
    reason: internal links only
  - rule: MCP02.schema.path-unbounded
    params:
      path: { remove: [path] }
      inDocument: { add: [layer, node] }
    reason: |
      route paths,
      not files
`))
	want := []Override{
		{Rule: "MCP02.schema.url-unbounded", Severity: "low", Reason: "internal links only"},
		{Rule: "MCP02.schema.path-unbounded", Params: map[string]ParamEdit{
			"path":       {Remove: []string{"path"}},
			"inDocument": {Add: []string{"layer", "node"}},
		}, Reason: "route paths,\nnot files\n"},
	}
	if !reflect.DeepEqual(c.Overrides, want) {
		t.Fatalf("overrides = %#v\nwant %#v", c.Overrides, want)
	}
	for _, sev := range []string{"info", "low", "medium", "high", "off"} {
		parseOK(t, ov("  - {rule: r, severity: "+sev+", reason: x}\n"))
	}
	// Absent, null and empty all mean no overrides.
	for _, in := range []string{v1, ov(""), v1 + "overrides: null\n", v1 + "overrides: []\n"} {
		if c := parseOK(t, in); c.Overrides != nil {
			t.Errorf("%q: overrides = %#v, want nil", in, c.Overrides)
		}
	}
}

// TestOverridesInvalid: every malformed override is a config error naming its key path.
func TestOverridesInvalid(t *testing.T) {
	long := strings.Repeat("a", 65)
	for _, c := range []struct{ name, in, path string }{
		{"empty rule", "  - {rule: \"\", severity: low, reason: x}\n", "overrides[0].rule"},
		{"rule space", "  - {rule: \"a b\", severity: low, reason: x}\n", "overrides[0].rule"},
		{"rule control", "  - {rule: \"a\\tb\", severity: low, reason: x}\n", "overrides[0].rule"},
		{"duplicate rule", "  - {rule: r, severity: low, reason: x}\n  - {rule: r, severity: info, reason: y}\n", "overrides[1].rule"},
		{"severity critical", "  - {rule: r, severity: critical, reason: x}\n", "overrides[0].severity"},
		{"severity upper", "  - {rule: r, severity: HIGH, reason: x}\n", "overrides[0].severity"},
		{"severity empty", "  - {rule: r, severity: \"\", reason: x}\n", "overrides[0]"},
		{"nothing to do", "  - {rule: r, reason: x}\n", "overrides[0]"},
		{"empty params", "  - {rule: r, params: {}, reason: x}\n", "overrides[0]"},
		{"bad key", "  - {rule: r, params: {path_x: {add: [a]}}, reason: x}\n", "overrides[0].params"},
		{"empty edit", "  - {rule: r, params: {path: {}}, reason: x}\n", "overrides[0].params.path"},
		{"empty lists", "  - {rule: r, params: {path: {add: [], remove: []}}, reason: x}\n", "overrides[0].params.path"},
		{"empty word", "  - {rule: r, params: {path: {add: [\"\"]}}, reason: x}\n", "overrides[0].params.path.add[0]"},
		{"null word", "  - {rule: r, params: {path: {add: [~]}}, reason: x}\n", "params"},
		{"bool word", "  - {rule: r, params: {path: {add: [true]}}, reason: x}\n", "params"},
		{"int word", "  - {rule: r, params: {path: {add: [123]}}, reason: x}\n", "params"},
		{"long word", "  - {rule: r, params: {path: {add: [" + long + "]}}, reason: x}\n", "overrides[0].params.path.add[0]"},
		{"space word", "  - {rule: r, params: {path: {add: [\"a b\"]}}, reason: x}\n", "overrides[0].params.path.add[0]"},
		{"non-ASCII word", "  - {rule: r, params: {path: {add: [\"pfadé\"]}}, reason: x}\n", "overrides[0].params.path.add[0]"},
		{"duplicate word", "  - {rule: r, params: {path: {add: [a, a]}}, reason: x}\n", "overrides[0].params.path.add[1]"},
		{"add and remove", "  - {rule: r, params: {path: {add: [a], remove: [a]}}, reason: x}\n", "overrides[0].params.path.remove[0]"},
		{"null edit", "  - {rule: r, params: {path: ~}, reason: x}\n", "overrides[0].params.path"},
		{"scalar edit", "  - {rule: r, params: {path: a}, reason: x}\n", "each params entry is a list key"},
		{"null add", "  - {rule: r, params: {path: {add: ~}}, reason: x}\n", "add must be a list of words"},
		{"unknown edit key", "  - {rule: r, params: {path: {drop: [a]}}, reason: x}\n", "params"},
		{"duplicate edit key", "  - {rule: r, params: {path: {add: [a], add: [b]}}, reason: x}\n", "add"},
		{"missing reason", "  - {rule: r, severity: low}\n", "overrides[0].reason"},
		{"blank reason", "  - {rule: r, severity: low, reason: \"   \"}\n", "overrides[0].reason"},
		{"reason control", "  - {rule: r, severity: low, reason: \"a\\u202Eb\"}\n", "overrides[0].reason"},
		{"unknown key", "  - {rule: r, severity: low, reason: x, scope: viewer}\n", "scope"},
	} {
		t.Run(c.name, func(t *testing.T) { _ = parseErr(t, ov(c.in), c.path) })
	}
}

// TestOverridesFlatParams: the issue's first sketch, params: { remove: [path] }, names the
// shape to use instead of the library's "cannot unmarshal".
func TestOverridesFlatParams(t *testing.T) {
	err := parseErr(t, ov("  - rule: MCP02.schema.path-unbounded\n    params: { remove: [path] }\n    reason: x\n"),
		"add and remove", "params: { path: { remove:")
	if strings.Contains(err.Error(), "unmarshal") {
		t.Errorf("library message leaked: %v", err)
	}
	if e := err.Error(); !strings.HasPrefix(e, FileName+":4:") {
		t.Errorf("error %q does not name line 4", e)
	}
}

// TestOverridesAlias: an alias inside params is refused like any other.
func TestOverridesAlias(t *testing.T) {
	_ = parseErr(t, ov("  - rule: r\n    params:\n      path: &p { add: [a] }\n      url: *p\n    reason: x\n"), "aliases")
}

// TestOverridesTooMany: more than 1000 overrides is refused by the decode layer's entry cap.
func TestOverridesTooMany(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 1001; i++ {
		b.WriteString("  - {rule: r, severity: low, reason: x}\n")
	}
	_ = parseErr(t, ov(b.String()), "more than 1000")
}

// TestQuoteClipsOnRune: Quote, used for reasons in the output, cuts a long value on a rune
// boundary and replaces controls.
func TestQuoteClipsOnRune(t *testing.T) {
	s := strings.Repeat("a", maxMessage-1) + "éé"
	q := Quote(s)
	if !strings.HasSuffix(q, "a…\"") {
		t.Errorf("Quote cut mid-rune or kept too much: %q", q[len(q)-12:])
	}
	if got := Quote("a\x1bb"); got != `"a?b"` {
		t.Errorf("Quote control = %s", got)
	}
}

// TestQuoteRedactsBeforeCut: an app token (about 520 characters) pasted into fastassert.yaml is
// longer than the cut, which would leave its first half in the message.
func TestQuoteRedactsBeforeCut(t *testing.T) {
	tok := "gh" + "s_123456_ey" + "J" + strings.Repeat("aB3-", 9) + ".ey" + "J" + strings.Repeat("xY_9", 75) + "." + strings.Repeat("Qz7k", 40)
	if q := Quote("x=" + tok); q != `"x=<redacted:github-token>"` {
		t.Errorf("Quote gave %d bytes, want the token redacted", len(q))
	}
}

// TestQuoteRedactsBeforeMapping: clip turns ESC into ?, which would leave a token after a colour
// code looking like the middle of a word.
func TestQuoteRedactsBeforeMapping(t *testing.T) {
	tok := "gh" + "p_" + strings.Repeat("Ab3", 12)
	if q := Quote("x=\x1b[32m" + tok + "\x1b[0m"); strings.Contains(q, tok) {
		t.Error("Quote kept a token after a colour code")
	}
}
