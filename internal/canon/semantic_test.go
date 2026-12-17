package canon

import "testing"

func mustParse(t *testing.T, s string) any {
	t.Helper()
	v, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("Parse(%s): %v", s, err)
	}
	return v
}

// TestSchemaEqual pins the closed cosmetic set (D6, P3): these spellings are the same schema,
// and nothing outside the list is.
func TestSchemaEqual(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want bool
	}{
		{"type string vs one-element array", `{"type":"string"}`, `{"type":["string"]}`, true},
		{"type array order", `{"type":["string","null"]}`, `{"type":["null","string"]}`, true},
		{"anyOf of types vs type array (spec example)", `{"anyOf":[{"type":"string"},{"type":"null"}]}`, `{"type":["string","null"]}`, true},
		{"oneOf of distinct types vs type array", `{"oneOf":[{"type":"null"},{"type":"string"}]}`, `{"type":["string","null"]}`, true},
		{"anyOf single branch vs type", `{"anyOf":[{"type":"string"}]}`, `{"type":"string"}`, true},
		{"anyOf merged with sibling keywords", `{"description":"d","anyOf":[{"type":"string"},{"type":"null"}]}`, `{"description":"d","type":["null","string"]}`, true},
		{"anyOf branch with a type array merges as a union", `{"anyOf":[{"type":["string","null"]},{"type":"null"}]}`, `{"type":["null","string"]}`, true},
		{"required as a set", `{"required":["a","b"]}`, `{"required":["b","a"]}`, true},
		{"nested under properties", `{"properties":{"x":{"type":"string"}}}`, `{"properties":{"x":{"type":["string"]}}}`, true},
		{"nested under $defs", `{"$defs":{"y":{"anyOf":[{"type":"integer"},{"type":"null"}]}}}`, `{"$defs":{"y":{"type":["null","integer"]}}}`, true},
		{"nested under items and allOf", `{"items":{"type":"string"},"allOf":[{"required":["a","b"]}]}`, `{"items":{"type":["string"]},"allOf":[{"required":["b","a"]}]}`, true},
		{"key order is not a difference", `{"type":"object","title":"t"}`, `{"title":"t","type":"object"}`, true},

		{"enum order is strict", `{"enum":["a","b"]}`, `{"enum":["b","a"]}`, false},
		{"oneOf integer and number is not a type array", `{"oneOf":[{"type":"integer"},{"type":"number"}]}`, `{"type":["integer","number"]}`, false},
		{"anyOf branch with a constraint is not merged", `{"anyOf":[{"type":"string","maxLength":5},{"type":"null"}]}`, `{"type":["string","null"],"maxLength":5}`, false},
		{"$ref is not the inlined schema", `{"properties":{"a":{"$ref":"#/$defs/s"}},"$defs":{"s":{"type":"string"}}}`, `{"properties":{"a":{"type":"string"}},"$defs":{"s":{"type":"string"}}}`, false},
		{"changed description", `{"description":"a"}`, `{"description":"b"}`, false},
		{"changed title", `{"title":"a"}`, `{"title":"b"}`, false},
		{"oneOf with repeated type matches nothing", `{"oneOf":[{"type":"string"},{"type":"string"}]}`, `{"type":"string"}`, false},
		{"anyOf next to an own type is not merged", `{"type":"string","anyOf":[{"type":"string"},{"type":"null"}]}`, `{"type":["string","null"]}`, false},
		{"boolean schemas are values", `{"additionalProperties":false}`, `{"additionalProperties":true}`, false},
		{"widened type", `{"type":"string"}`, `{"type":["string","null"]}`, false},
		{"required set changed", `{"required":["a"]}`, `{"required":["a","b"]}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := mustParse(t, tt.a), mustParse(t, tt.b)
			if got := SchemaEqual(a, b); got != tt.want {
				t.Fatalf("SchemaEqual(%s, %s) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
			if got := SchemaEqual(b, a); got != tt.want {
				t.Fatalf("SchemaEqual is not symmetric for %s / %s", tt.a, tt.b)
			}
		})
	}
}

// TestSchemaEqualPropertyNamedType: a property called "type" is a name, not the keyword.
func TestSchemaEqualPropertyNamedType(t *testing.T) {
	a := mustParse(t, `{"properties":{"type":{"type":"string"}}}`)
	b := mustParse(t, `{"properties":{"type":{"type":["string"]}}}`)
	if !SchemaEqual(a, b) {
		t.Fatal("a property named type must be compared as a schema")
	}
	// Hostile shapes must not panic.
	for _, s := range []string{
		`{"properties":{"type":"x"}}`, `{"properties":[1]}`, `{"anyOf":{"type":"string"}}`,
		`{"type":3}`, `{"required":"a"}`, `{"items":[true,{"type":"string"}]}`, `true`, `[]`, `null`,
		`{"anyOf":[1,{"type":"null"}]}`, `{"type":["string",1]}`,
		`{"anyOf":[{"type":["string",1]},{"type":"null"}]}`, `{"oneOf":[{"type":{}}]}`,
	} {
		v := mustParse(t, s)
		_ = SchemaEqual(v, v)
	}
}
