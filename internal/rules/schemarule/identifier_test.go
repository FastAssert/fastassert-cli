package schemarule

import "testing"

// TestIdentifier (cli#21, B23, F2): a path- or exec-named string whose own instance also takes a
// number is an identifier (an alias or an integer id), not a file path or a command. "Takes a
// number" is a conjunction, like acceptsString: every part allows a number, every anyOf/oneOf
// (and then/else) group has a branch that does, and some part or branch names integer or
// number. A schema narrowed back to string, or a number only inside an array, stays HIGH
// (Review focus 3).
func TestIdentifier(t *testing.T) {
	// The 3D server's values[].path, copied from its lock (set_params).
	valuesPath := `{"anyOf":[{"maximum":9007199254740991,"minimum":-9007199254740991,"type":"integer"},{"items":{"anyOf":[{"maximum":9007199254740991,"minimum":-9007199254740991,"type":"integer"},{"enum":["x","y","z"],"type":"string"},{"items":{"anyOf":[{"maximum":9007199254740991,"minimum":-9007199254740991,"type":"integer"},{"type":"string"}]},"maxItems":2,"minItems":2,"type":"array"},{"items":{"maximum":9007199254740991,"minimum":-9007199254740991,"type":"integer"},"maxItems":3,"minItems":2,"type":"array"}]},"minItems":1,"type":"array"}]}`
	cases := []struct {
		name string
		tool string
		want []fnd
	}{
		// Moved out of the path and exec classes.
		{"command anyOf string integer", tool(closed(`"command":{"anyOf":[{"type":"string"},{"maximum":9,"minimum":0,"type":"integer"}]}`)),
			[]fnd{g(idU, "info", "", "/properties/command")}},
		{"command type string integer", tool(closed(`"command":{"type":["string","integer"]}`)), []fnd{g(idU, "info", "", "/properties/command")}},
		{"values[].path from the lock", tool(closed(`"values":{"type":"array","maxItems":8,"items":{"type":"object","additionalProperties":false,"properties":{"path":` + valuesPath + `}}}`)),
			[]fnd{g(idU, "info", "", "/properties/values/items/properties/path/anyOf/1/items/anyOf/2/items")}},
		{"path number or string", tool(closed(`"path":{"type":["number","string"],"maxLength":64}`)), nil},

		// Stays HIGH: narrowed back to string, or the number only inside an array.
		{"ref narrowed by type string", tool(`{"type":"object","additionalProperties":false,"properties":{"path":{"$ref":"#/$defs/Scalar","type":"string"}},"$defs":{"Scalar":{"anyOf":[{"type":"string"},{"type":"integer"}]}}}`),
			[]fnd{pHigh("/properties/path")}},
		{"allOf narrowed to string", tool(closed(`"path":{"type":["string","integer"],"allOf":[{"type":"string"}]}`)), []fnd{pHigh("/properties/path")}},
		{"oneOf string or integer, narrowed", tool(closed(`"cmd":{"type":"string","oneOf":[{"type":"string"},{"type":"integer"}]}`)), []fnd{uHighAt("/properties/cmd")}},
		{"string or array of integer", tool(closed(`"path":{"anyOf":[{"type":"string"},{"type":"array","maxItems":3,"items":{"type":"integer","maximum":9}}]}`)), []fnd{pHigh("/properties/path")}},
		{"integer or array of string", tool(closed(`"path":{"anyOf":[{"type":"integer","maximum":9},{"type":"array","maxItems":3,"items":{"type":"string"}}]}`)), []fnd{pHigh("/properties/path/anyOf/1/items")}},
		{"files array of string", tool(closed(`"files":{"type":"array","maxItems":3,"items":{"type":"string"}}`)), []fnd{pHigh("/properties/files/items")}},
		{"no number type named", tool(closed(`"path":{"anyOf":[{"type":"string"},{}]}`)), []fnd{pHigh("/properties/path")}},
		{"exec string only", tool(closed(`"command":{"type":"string"}`)), []fnd{uHighAt("/properties/command")}},
		// Stays HIGH: a part whose not, if/then/else or bounds may refuse every number:
		// the test does not evaluate them, so it reads them as refusing.
		{"not integer", tool(closed(`"path":{"type":["string","integer"],"not":{"type":"integer"}}`)), []fnd{pHigh("/properties/path")}},
		{"command not integer", tool(closed(`"command":{"type":["string","integer"],"not":{"type":"integer"}}`)), []fnd{uHighAt("/properties/command")}},
		{"if integer then false", tool(closed(`"path":{"if":{"type":"integer"},"then":false,"else":{"type":["string","integer"]}}`)), []fnd{pHigh("/properties/path")}},
		{"if then integer else string", tool(closed(`"path":{"if":{"minLength":1},"then":{"type":"integer","maximum":9},"else":{"type":"string"}}`)), []fnd{pHigh("/properties/path")}},
		{"minimum above maximum", tool(closed(`"path":{"type":["string","integer"],"minimum":5,"maximum":1}`)), []fnd{pHigh("/properties/path")}},
		{"malformed type", tool(closed(`"path":{"type":5}`)), []fnd{g(idNA, "high", "bad-type", "/properties/path")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := checkTools(t, c.tool); !eqFnd(got, c.want) {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func uHighAt(path string) fnd { return g(idU, "high", "exec-name", path) }

// TestAllowsNumber: one part's verdict; a malformed type is read as not allowing (the safe side:
// the string stays in its class).
func TestAllowsNumber(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{`{}`, true}, {`true`, true}, {`false`, false},
		{`{"not":{}}`, false}, {`{"not":true}`, false}, {`{"not":{"type":"string"}}`, false}, {`{"not":false}`, false},
		{`{"if":{"type":"integer"},"then":false}`, false}, {`{"if":{},"then":{"type":"integer"},"else":{"type":"string"}}`, false},
		{`{"if":{},"then":{"type":"integer"},"else":{"type":"number"}}`, true}, {`{"if":{},"then":{"maximum":3}}`, true},
		{`{"minimum":5,"maximum":1}`, false}, {`{"exclusiveMinimum":1,"exclusiveMaximum":1}`, false}, {`{"minimum":1,"exclusiveMaximum":1}`, false},
		{`{"minimum":1,"maximum":1}`, true}, {`{"minimum":"a","maximum":1}`, true},
		{`{"type":"integer"}`, true}, {`{"type":"number"}`, true}, {`{"type":["string","integer"]}`, true},
		{`{"type":"string"}`, false}, {`{"type":["string","null"]}`, false}, {`{"type":5}`, false}, {`{"type":[]}`, false},
		{`{"const":3}`, true}, {`{"const":"x"}`, false}, {`{"const":null}`, false},
		{`{"enum":["a",1]}`, true}, {`{"enum":["a","b"]}`, false}, {`{"enum":[]}`, false}, {`{"enum":"a"}`, false},
		{`{"type":["string","integer"],"const":"x"}`, false}, {`{"type":["string","integer"],"enum":["a","b"]}`, false},
	} {
		if got := allowsNumber(parse(t, c.in)); got != c.want {
			t.Errorf("allowsNumber(%s) = %v, want %v", c.in, got, c.want)
		}
	}
}
