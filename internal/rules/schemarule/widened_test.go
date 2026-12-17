package schemarule

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// entry is a tool entry named t with schema as its inputSchema ("" for none).
func entry(t testing.TB, schema string) map[string]any {
	t.Helper()
	m := map[string]any{"name": "t"}
	if schema != "" {
		m["inputSchema"] = parse(t, schema)
	}
	return m
}

func changed(t testing.TB, old, new string) lock.Change {
	t.Helper()
	return lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: "t",
		Old: entry(t, old), New: entry(t, new), LockLine: 7}
}

// wcheck runs Check on one tool-changed of tool t from old to new (no run, so only widened).
func wcheck(t testing.TB, old, new string) []fnd {
	t.Helper()
	return summarize(checkFiles(t, rules.Input{Changes: []lock.Change{changed(t, old, new)}}))
}

func w(sev, detail, path string) fnd { return g(idW, sev, detail, path) }

func prop(schema string) string { return closed(`"x":` + schema) }

const px = "/properties/x"

func TestWidenedCases(t *testing.T) {
	cases := []struct {
		name     string
		old, new string
		want     []fnd // old -> new
		back     []fnd // new -> old (the narrowing twin)
	}{
		{"integer to number", prop(`{"type":"integer"}`), prop(`{"type":"number"}`), []fnd{w("high", "type-grew", px)}, nil},
		{"type removed", prop(`{"type":"string","maxLength":5}`), prop(`{"maxLength":5}`), []fnd{w("high", "type-grew", px)}, nil},
		{"type gains null", prop(`{"type":"string"}`), prop(`{"type":["string","null"]}`), []fnd{w("high", "type-grew", px)}, nil},
		{"type string to integer", prop(`{"type":"string"}`), prop(`{"type":"integer"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"false to a schema", prop(`false`), prop(`{"type":"string","maxLength":3}`), []fnd{w("high", "type-grew", px)}, nil},
		{"enum gains a value", prop(`{"type":"string","enum":["a","b"]}`), prop(`{"type":"string","enum":["a","b","c"]}`), []fnd{w("high", "enum-grew", px)}, nil},
		{"enum removed", prop(`{"type":"string","enum":["a"]}`), prop(`{"type":"string"}`), []fnd{w("high", "enum-removed", px)}, nil},
		{"const removed", prop(`{"type":"string","const":"a"}`), prop(`{"type":"string"}`), []fnd{w("high", "const-removed", px)}, nil},
		{"enum one to const", prop(`{"enum":["a"]}`), prop(`{"const":"a"}`), nil, nil},
		{"enum two to const", prop(`{"enum":["a","b"]}`), prop(`{"const":"a"}`), nil, []fnd{w("high", "enum-grew", px)}},
		{"enum reordered", prop(`{"enum":["a","b"]}`), prop(`{"enum":["b","a"]}`), nil, nil},
		{"enum value of an excluded type", prop(`{"type":"string","enum":["a"]}`), prop(`{"type":"string","enum":["a",1]}`), nil, nil},
		{"type grows under an enum", prop(`{"type":"string","enum":["a"]}`), prop(`{"type":["string","integer"],"enum":["a"]}`), nil, nil},
		{"type grows to admit an enum value", prop(`{"type":"string","enum":["a",1]}`), prop(`{"type":["string","integer"],"enum":["a",1]}`), []fnd{w("high", "type-grew", px)}, nil},
		{"maximum raised", prop(`{"type":"integer","maximum":10}`), prop(`{"type":"integer","maximum":100}`), []fnd{w("high", "maximum-relaxed", px)}, nil},
		{"maximum removed", prop(`{"type":"integer","maximum":10}`), prop(`{"type":"integer"}`), []fnd{w("high", "maximum-removed", px)}, nil},
		{"maximum to exclusiveMaximum", prop(`{"type":"integer","maximum":10}`), prop(`{"type":"integer","exclusiveMaximum":10}`), nil, []fnd{w("high", "exclusiveMaximum-relaxed", px)}},
		{"minimum lowered", prop(`{"type":"number","minimum":0}`), prop(`{"type":"number","minimum":-5}`), []fnd{w("high", "minimum-relaxed", px)}, nil},
		{"exclusiveMinimum to minimum", prop(`{"type":"number","exclusiveMinimum":0}`), prop(`{"type":"number","minimum":0}`), []fnd{w("high", "exclusiveMinimum-relaxed", px)}, nil},
		{"minLength lowered", prop(`{"type":"string","minLength":3,"maxLength":9}`), prop(`{"type":"string","minLength":1,"maxLength":9}`), []fnd{w("high", "minLength-relaxed", px)}, nil},
		{"maxItems removed", prop(`{"type":"array","maxItems":3}`), prop(`{"type":"array"}`), []fnd{w("high", "maxItems-removed", px)}, nil},
		{"maxProperties raised", `{"type":"object","maxProperties":2}`, `{"type":"object","maxProperties":3}`, []fnd{w("high", "maxProperties-relaxed", "")}, nil},
		{"maxContains raised", prop(`{"type":"array","contains":{"type":"string"},"maxContains":1}`), prop(`{"type":"array","contains":{"type":"string"},"maxContains":2}`), []fnd{w("high", "maxContains-relaxed", px)}, nil},
		{"bound not a number", prop(`{"type":"integer","maximum":"10"}`), prop(`{"type":"integer","maximum":"20"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"draft-04 exclusiveMaximum", prop(`{"type":"integer","maximum":10,"exclusiveMaximum":true}`), prop(`{"type":"integer","maximum":10}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"pattern removed", prop(`{"type":"string","pattern":"^[a-z]+$"}`), prop(`{"type":"string"}`), []fnd{w("high", "pattern-removed", px)}, nil},
		{"pattern changed", prop(`{"type":"string","pattern":"^[a-z]+$"}`), prop(`{"type":"string","pattern":"^[a-z0-9]+$"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"format removed", prop(`{"type":"string","format":"uuid"}`), prop(`{"type":"string"}`), []fnd{w("high", "format-removed", px)}, nil},
		{"pattern removed, enum added", prop(`{"type":"string","pattern":"^[a-z]+$"}`), prop(`{"type":"string","enum":["a","B"]}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"type grows, maxLength added", prop(`{"type":"string"}`), prop(`{"type":["string","integer"],"maxLength":4}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"required dropped", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"}},"required":["a"]}`,
			`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"}}}`, []fnd{w("high", "required-dropped", "")}, nil},
		{"required dropped with its property", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer"}},"required":["a"]}`,
			`{"type":"object","additionalProperties":false,"properties":{}}`, nil, nil},
		{"additionalProperties opened", closed(``), `{"type":"object","properties":{}}`, []fnd{w("high", "additionalProperties-opened", "")}, nil},
		{"additionalProperties to a schema", closed(``), `{"type":"object","properties":{},"additionalProperties":{"type":"string","maxLength":2}}`, []fnd{w("high", "additionalProperties-opened", "")}, nil},
		{"unevaluatedProperties opened", `{"type":"object","unevaluatedProperties":false}`, `{"type":"object"}`, []fnd{w("high", "unevaluatedProperties-opened", "")}, nil},
		{"additionalProperties schema to true", `{"type":"object","additionalProperties":{"type":"string"}}`, `{"type":"object","additionalProperties":true}`, []fnd{w("medium", "cannot-prove-narrower", "")}, nil},
		{"multipleOf changed", prop(`{"type":"integer","multipleOf":4}`), prop(`{"type":"integer","multipleOf":2}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"multipleOf removed", prop(`{"type":"integer","multipleOf":4}`), prop(`{"type":"integer"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, nil},
		{"not changed", prop(`{"type":"string","not":{"const":"a"}}`), prop(`{"type":"string","not":{"const":"b"}}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"unfollowed ref changed", prop(`{"$ref":"https://example.com/a"}`), prop(`{"$ref":"https://example.com/b"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"if changed", prop(`{"type":"string","if":{"maxLength":2},"then":{"pattern":"^a"}}`), prop(`{"type":"string","if":{"maxLength":3},"then":{"pattern":"^a"}}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"anyOf branch count", prop(`{"anyOf":[{"type":"string","maxLength":2},{"type":"integer","maximum":3}]}`),
			prop(`{"anyOf":[{"type":"string","maxLength":9},{"type":"integer","maximum":3},{"type":"boolean"}]}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"anyOf branch widened", prop(`{"anyOf":[{"type":"string","maxLength":2},{"type":"integer","maximum":3}]}`),
			prop(`{"anyOf":[{"type":"string","maxLength":2},{"type":"integer","maximum":30}]}`), []fnd{w("high", "maximum-relaxed", px+"/anyOf/1")}, nil},
		{"oneOf branch widened", prop(`{"oneOf":[{"type":"string","maxLength":2},{"type":"integer"}]}`),
			prop(`{"oneOf":[{"type":"string","maxLength":5},{"type":"integer"}]}`), []fnd{w("high", "maxLength-relaxed", px+"/oneOf/0")}, nil},
		{"allOf folded", prop(`{"allOf":[{"type":"string"},{"maxLength":5}]}`), prop(`{"type":"string"}`), []fnd{w("high", "maxLength-removed", px)}, nil},
		{"allOf nested property", `{"allOf":[{"type":"object","properties":{"n":{"type":"integer","maximum":1}}}]}`,
			`{"allOf":[{"type":"object","properties":{"n":{"type":"integer","maximum":2}}}]}`, []fnd{w("high", "maximum-relaxed", "/properties/n")}, nil},
		{"duplicate bound takes the tightest", prop(`{"type":"integer","allOf":[{"maximum":10},{"maximum":5}]}`), prop(`{"type":"integer","maximum":7}`), []fnd{w("high", "maximum-relaxed", px)}, nil},
		{"duplicate bound, no change in effect", prop(`{"type":"integer","allOf":[{"maximum":10},{"maximum":5}]}`), prop(`{"type":"integer","maximum":5}`), nil, nil},
		{"duplicate type intersects", prop(`{"allOf":[{"type":["string","integer"]},{"type":"string"}]}`), prop(`{"type":["string","integer"]}`), []fnd{w("high", "type-grew", px)}, nil},
		{"duplicate enum intersects", prop(`{"allOf":[{"enum":["a","b"]},{"enum":["b","c"]}]}`), prop(`{"enum":["b","c"]}`), []fnd{w("high", "enum-grew", px)}, nil},
		{"duplicate pattern", prop(`{"type":"string","allOf":[{"pattern":"^a"},{"pattern":"b$"}]}`), prop(`{"type":"string","allOf":[{"pattern":"^a"},{"pattern":"c$"}]}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"duplicate pattern removed", prop(`{"type":"string","allOf":[{"pattern":"^a"},{"pattern":"b$"}]}`), prop(`{"type":"string","pattern":"^a"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"pydantic $defs enum grows", `{"type":"object","additionalProperties":false,"properties":{"mode":{"$ref":"#/$defs/Mode"}},"$defs":{"Mode":{"enum":["fast","safe"],"title":"Mode","type":"string"}}}`,
			`{"type":"object","additionalProperties":false,"properties":{"mode":{"$ref":"#/$defs/Mode"}},"$defs":{"Mode":{"enum":["fast","safe","all"],"title":"Mode","type":"string"}}}`, []fnd{w("high", "enum-grew", "/properties/mode")}, nil},
		{"$defs rename, same body", `{"type":"object","additionalProperties":false,"properties":{"mode":{"$ref":"#/$defs/Mode"}},"$defs":{"Mode":{"enum":["fast","safe"],"type":"string"}}}`,
			`{"type":"object","additionalProperties":false,"properties":{"mode":{"$ref":"#/$defs/RunMode"}},"$defs":{"RunMode":{"enum":["fast","safe"],"type":"string"}}}`, nil, nil},
		{"respelling here, widening there", closed(`"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"b":{"type":"integer","maximum":5}`),
			closed(`"a":{"type":["null","string"]},"b":{"type":"integer","maximum":6}`), []fnd{w("high", "maximum-relaxed", "/properties/b")}, nil},
		{"zod respelling", closed(`"a":{"anyOf":[{"type":"string"},{"type":"null"}],"description":"x"}`), closed(`"a":{"type":["string","null"],"description":"x"}`), nil, nil},
		{"property added", closed(`"a":{"type":"integer"}`), closed(`"a":{"type":"integer"},"b":{"type":"integer"}`), nil, nil},
		{"type added", prop(`{}`), prop(`{"type":"string"}`), nil, []fnd{w("high", "type-grew", px)}},
		{"cyclic ref to an open ref", `{"type":"object","properties":{"x":{"$ref":"#"}},"$defs":{"Any":{}}}`, `{"type":"object","properties":{"x":{"$ref":"#/$defs/Any"}},"$defs":{"Any":{}}}`,
			[]fnd{w("medium", "cannot-prove-narrower", px)}, nil},
		{"cyclic ref, then a sibling", `{"type":"object","properties":{"x":{"$ref":"#"},"y":{"type":"integer"}},"$defs":{"Any":{}}}`,
			`{"type":"object","properties":{"x":{"$ref":"#/$defs/Any"},"y":{"type":"integer"}},"$defs":{"Any":{}}}`, []fnd{w("medium", "cannot-prove-narrower", px)}, nil},
		{"ref into a folded anyOf branch", `{"type":"object","properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"b":{"$ref":"#/properties/a/anyOf/0","maxLength":5}}}`,
			`{"type":"object","properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"b":{"$ref":"#/properties/a/anyOf/0"}}}`, []fnd{w("high", "maxLength-removed", "/properties/b")}, nil},
		{"self ref loop", `{"$ref":"#"}`, `{"$ref":"#","type":"object"}`, nil, []fnd{w("high", "type-grew", "")}},
		{"items false to a schema", prop(`{"type":"array","items":false}`), prop(`{"type":"array","items":{"type":"string"}}`), []fnd{w("medium", "cannot-prove-narrower", px)}, nil},
		// Fix round 1: a value set is proven only by value (#1).
		{"enum and pattern, pattern removed", prop(`{"type":"string","enum":["a","b"],"pattern":"^[ab]$"}`), prop(`{"type":"string","enum":["a","b"]}`), []fnd{w("medium", "cannot-prove-narrower", px)}, nil},
		{"enum, maximum removed (all values in range)", prop(`{"type":"integer","enum":[1,2],"maximum":5}`), prop(`{"type":"integer","enum":[1,2]}`), nil, nil},
		{"enum, maximum removed (a value out of range)", prop(`{"type":"integer","enum":[1,9],"maximum":5}`), prop(`{"type":"integer","enum":[1,9]}`), []fnd{w("high", "maximum-removed", px)}, nil},
		{"const, maxLength removed", prop(`{"const":"abc","maxLength":10}`), prop(`{"const":"abc"}`), nil, nil},
		{"enum grows by a value maxLength rejects", prop(`{"type":"string","enum":["a"],"maxLength":3}`), prop(`{"type":"string","enum":["a","bbbbbb"],"maxLength":3}`), nil, nil},
		{"enum with a long value, maxLength removed", prop(`{"type":"string","enum":["a","bbbbbb"],"maxLength":3}`), prop(`{"type":"string","enum":["a","bbbbbb"]}`), []fnd{w("high", "maxLength-removed", px)}, nil},
		{"maxLength counts code points", prop(`{"type":"string","enum":["\u00e9\u00e9"],"maxLength":2}`), prop(`{"type":"string","enum":["\u00e9\u00e9"]}`), nil, nil},
		{"open to an enum maxLength rejected", prop(`{"type":"string","maxLength":3}`), prop(`{"enum":["bbbbbb"]}`), []fnd{w("high", "maxLength-removed", px)}, []fnd{w("high", "enum-removed", px)}},
		{"enum removed under the same pattern", prop(`{"type":"string","enum":["a","b"],"pattern":"^[ab]$"}`), prop(`{"type":"string","pattern":"^[ab]$"}`), []fnd{w("medium", "cannot-prove-narrower", px)}, []fnd{w("medium", "cannot-prove-narrower", px)}},
		{"unchanged value set elsewhere", closed(`"a":{"type":"string","enum":["a"],"pattern":"^a$"},"b":{"type":"integer","maximum":1}`),
			closed(`"a":{"type":"string","enum":["a"],"pattern":"^a$"},"b":{"type":"integer","maximum":2}`), []fnd{w("high", "maximum-relaxed", "/properties/b")}, nil},
		{"enum of 0..70 to minimum 0", prop(`{"type":"integer","enum":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70]}`), prop(`{"type":"integer","minimum":0}`), []fnd{w("high", "enum-removed", px)}, nil},
		{"string enum to maxLength", prop(`{"type":"string","enum":["","x","y","xx","yy"]}`), prop(`{"type":"string","maxLength":2}`), []fnd{w("medium", "cannot-prove-narrower", px)}, nil},
		{"string enum to open string", prop(`{"type":"string","enum":["","x","y","xx","yy"]}`), prop(`{"type":"string"}`), []fnd{w("high", "enum-removed", px)}, nil},
		// Integer-only bounds (#2).
		{"integer maximum to exclusiveMaximum + 1", prop(`{"type":"integer","maximum":5}`), prop(`{"type":"integer","exclusiveMaximum":6}`), nil, nil},
		{"integer maximum to a fraction", prop(`{"type":"integer","maximum":5}`), prop(`{"type":"integer","maximum":5.5}`), nil, nil},
		{"integer minimum to exclusiveMinimum - 1", prop(`{"type":"integer","minimum":1}`), prop(`{"type":"integer","exclusiveMinimum":0}`), nil, nil},
		{"integer maximum to exclusiveMaximum + 2", prop(`{"type":"integer","maximum":5}`), prop(`{"type":"integer","exclusiveMaximum":7}`), []fnd{w("high", "maximum-relaxed", px)}, nil},
		{"number maximum to exclusiveMaximum + 1", prop(`{"type":"number","maximum":5}`), prop(`{"type":"number","exclusiveMaximum":6}`), []fnd{w("high", "maximum-relaxed", px)}, nil},
		// anyOf/oneOf reorders (#3).
		{"anyOf reordered", prop(`{"anyOf":[{"type":"string","maxLength":5},{"type":"string","maxLength":10}]}`), prop(`{"anyOf":[{"type":"string","maxLength":10},{"type":"string","maxLength":5}]}`), nil, nil},
		{"anyOf reordered, integer and number", prop(`{"anyOf":[{"type":"integer","minimum":0},{"type":"number"}]}`), prop(`{"anyOf":[{"type":"number"},{"type":"integer","minimum":0}]}`), nil, nil},
		{"oneOf reordered through refs", `{"type":"object","properties":{"x":{"oneOf":[{"$ref":"#/$defs/A"},{"$ref":"#/$defs/B"}]}},"$defs":{"A":{"type":"string","maxLength":1},"B":{"type":"integer","maximum":1}}}`,
			`{"type":"object","properties":{"x":{"oneOf":[{"$ref":"#/$defs/B"},{"$ref":"#/$defs/A"}]}},"$defs":{"A":{"type":"string","maxLength":1},"B":{"type":"integer","maximum":1}}}`, nil, nil},
		// Fix round 2 ruling: a new branch equal to an old branch at another index makes every
		// proven finding under that combinator cannot-prove-narrower, so this real widening is
		// MEDIUM (accepted: precision over recall).
		{"anyOf shifted and widened", prop(`{"anyOf":[{"type":"string","maxLength":5},{"type":"string","maxLength":10}]}`), prop(`{"anyOf":[{"type":"string","maxLength":10},{"type":"string","maxLength":20}]}`),
			[]fnd{w("medium", "cannot-prove-narrower", px+"/anyOf/0"), w("medium", "cannot-prove-narrower", px+"/anyOf/1")}, nil},
		{"anyOf shifted, union narrowed", prop(`{"anyOf":[{"type":"string","maxLength":10},{"type":"string","maxLength":5}]}`), prop(`{"anyOf":[{"type":"string","maxLength":5},{"type":"string","maxLength":8}]}`),
			[]fnd{w("medium", "cannot-prove-narrower", px+"/anyOf/1")}, []fnd{w("medium", "cannot-prove-narrower", px+"/anyOf/0")}},
		{"anyOf branch body changed through a ref", `{"type":"object","properties":{"x":{"anyOf":[{"$ref":"#/$defs/A"},{"type":"null"}]}},"$defs":{"A":{"type":"string","maxLength":1}}}`,
			`{"type":"object","properties":{"x":{"anyOf":[{"$ref":"#/$defs/A"},{"type":"null"}]}},"$defs":{"A":{"type":"string","maxLength":2}}}`, []fnd{w("high", "maxLength-relaxed", px+"/anyOf/0")}, nil},
		// Integers beyond int64 (#4).
		{"huge integer enum", prop(`{"type":"integer","enum":[1e300]}`), prop(`{"type":"number","enum":[1e300]}`), nil, nil},
		{"fraction admitted by number", prop(`{"type":"integer","enum":[1.5,2]}`), prop(`{"type":"number","enum":[1.5,2]}`), []fnd{w("high", "type-grew", px)}, nil},
		// An unsatisfiable side (#5).
		{"contains bounds without contains", prop(`{"type":"array","minContains":5,"maxContains":1}`), prop(`{"type":"array","maxItems":3}`), nil, []fnd{w("high", "maxItems-removed", px)}},
		{"contains bounds with contains", prop(`{"type":"array","contains":{"type":"string"},"minContains":5,"maxContains":1}`), prop(`{"type":"array","contains":{"type":"string"},"maxItems":3}`), []fnd{w("high", "type-grew", px)}, nil},
		{"both sides empty", prop(`{"type":"integer","minimum":6,"maximum":1}`), prop(`{"type":"integer","minimum":5,"maximum":1}`), nil, nil},
		{"empty to typeless", prop(`{"type":"integer","minimum":6,"maximum":1}`), prop(`{"minimum":5,"maximum":1}`), []fnd{w("high", "type-grew", px)}, nil},
		{"empty by an exclusive bound", prop(`{"type":"number","minimum":1,"exclusiveMaximum":1}`), prop(`{"type":"number","minimum":2,"exclusiveMaximum":1}`), nil, nil},
		{"empty integer range", prop(`{"type":"integer","exclusiveMinimum":1,"exclusiveMaximum":2}`), prop(`{"type":"integer","exclusiveMinimum":1,"exclusiveMaximum":1.5}`), nil, nil},
		{"empty integer range opens to admit 2", prop(`{"type":"integer","exclusiveMinimum":1,"exclusiveMaximum":2}`), prop(`{"type":"integer","exclusiveMinimum":1,"exclusiveMaximum":2.5}`), []fnd{w("high", "type-grew", px)}, nil},
		// Final review F2: an unsatisfiable instance becoming {} (nil type set vs empty one).
		{"unsatisfiable allOf to {} at the root", `{"allOf":[{"type":"string"},{"type":"boolean"}]}`, `{}`, []fnd{w("high", "type-grew", "")}, nil},
		{"unsatisfiable allOf to {}", prop(`{"allOf":[{"type":"string"},{"type":"boolean"}]}`), prop(`{}`), []fnd{w("high", "type-grew", px)}, nil},
		{"string and integer to {}", prop(`{"type":"string","allOf":[{"type":"integer"}]}`), prop(`{}`), []fnd{w("high", "type-grew", px)}, nil},
		// Final review F3: only one side's anyOf folds to a type array (Optional[str]).
		{"Optional[str] maxLength removed", prop(`{"anyOf":[{"type":"string","maxLength":3},{"type":"null"}]}`), prop(`{"anyOf":[{"type":"string"},{"type":"null"}]}`),
			[]fnd{w("high", "maxLength-removed", px+"/anyOf/0")}, nil},
		{"Optional[str] maxLength raised", prop(`{"anyOf":[{"type":"string","maxLength":3},{"type":"null"}],"default":null}`), prop(`{"anyOf":[{"type":"string","maxLength":9},{"type":"null"}],"default":null}`),
			[]fnd{w("high", "maxLength-relaxed", px+"/anyOf/0")}, nil},
		{"Optional[str] oneOf maxLength removed", prop(`{"oneOf":[{"type":"null"},{"type":"string","maxLength":3}]}`), prop(`{"oneOf":[{"type":"null"},{"type":"string"}]}`),
			[]fnd{w("high", "maxLength-removed", px+"/oneOf/1")}, nil},
		// Final review F4: a keyword that cannot reject anything is no bound.
		{"minLength 0 removed", prop(`{"type":"string","minLength":0}`), prop(`{"type":"string"}`), nil, nil},
		{"minItems 0 removed", prop(`{"type":"array","minItems":0}`), prop(`{"type":"array"}`), nil, nil},
		{"minProperties 0 removed", prop(`{"type":"object","minProperties":0}`), prop(`{"type":"object"}`), nil, nil},
		{"maxLength on an integer removed", prop(`{"type":"integer","maxLength":5}`), prop(`{"type":"integer"}`), nil, nil},
		{"maximum on a string removed", prop(`{"type":"string","maximum":5}`), prop(`{"type":"string"}`), nil, nil},
		{"pattern on an integer removed", prop(`{"type":"integer","pattern":"x"}`), prop(`{"type":"integer"}`), nil, nil},
		{"format on an integer removed", prop(`{"type":"integer","format":"uuid"}`), prop(`{"type":"integer"}`), nil, nil},
		{"maxItems on a string or null removed", prop(`{"type":["string","null"],"maxItems":1}`), prop(`{"type":["string","null"]}`), nil, nil},
		// ... and their real-widening twins stay HIGH.
		{"minLength 1 removed", prop(`{"type":"string","minLength":1}`), prop(`{"type":"string"}`), []fnd{w("high", "minLength-removed", px)}, nil},
		{"minItems 1 removed", prop(`{"type":"array","minItems":1}`), prop(`{"type":"array"}`), []fnd{w("high", "minItems-removed", px)}, nil},
		{"maxLength on a string removed", prop(`{"type":"string","maxLength":5}`), prop(`{"type":"string"}`), []fnd{w("high", "maxLength-removed", px)}, nil},
		{"maximum on a number removed", prop(`{"type":"number","maximum":5}`), prop(`{"type":"number"}`), []fnd{w("high", "maximum-removed", px)}, nil},
		{"pattern on a string removed", prop(`{"type":"string","pattern":"x"}`), prop(`{"type":"string"}`), []fnd{w("high", "pattern-removed", px)}, nil},
		{"maxLength on a typeless removed", prop(`{"maxLength":5}`), prop(`{}`), []fnd{w("high", "maxLength-removed", px)}, nil},
		{"maxLength on string or integer removed", prop(`{"type":["string","integer"],"maxLength":5}`), prop(`{"type":["string","integer"]}`), []fnd{w("high", "maxLength-removed", px)}, nil},
		// Recorded limit, B23 (cli#21): moving a path out of path-unbounded by adding a required
		// kind const beside it, or by renaming it to object_path, is not a widening the gate sees.
		{"recorded limit, B23: kind const added beside path", `{"type":"object","properties":{"path":{"type":"string"}}}`,
			`{"type":"object","required":["kind"],"properties":{"kind":{"const":"object"},"path":{"type":"string"}}}`, nil, nil},
		{"recorded limit, B23: path renamed object_path", `{"type":"object","properties":{"path":{"type":"string"}}}`,
			`{"type":"object","properties":{"object_path":{"type":"string"}}}`, nil, nil},
		// F2 (B23): widening a path or command to take a number is seen: HIGH type-grew, or MEDIUM
		// when the number branch carries its own keywords.
		{"B23: path widened to string or integer", closed(`"path":{"type":"string"}`), closed(`"path":{"type":["string","integer"]}`),
			[]fnd{w("high", "type-grew", "/properties/path")}, nil},
		{"B23: command widened to anyOf string integer", closed(`"command":{"type":"string"}`), closed(`"command":{"anyOf":[{"type":"string"},{"type":"integer"}]}`),
			[]fnd{w("high", "type-grew", "/properties/command")}, nil},
		{"B23: path widened to string or bounded integer", closed(`"path":{"type":"string"}`), closed(`"path":{"anyOf":[{"type":"string"},{"type":"integer","minimum":0,"maximum":9}]}`),
			[]fnd{w("medium", "cannot-prove-narrower", "/properties/path")}, []fnd{w("medium", "cannot-prove-narrower", "/properties/path")}},
		{"several relaxations, one finding", prop(`{"type":"integer","minimum":0,"maximum":10}`), prop(`{"type":"integer","minimum":-1,"maximum":11}`), []fnd{w("high", "minimum-relaxed", px)}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := wcheck(t, c.old, c.new); !slices.Equal(got, nonNil(c.want)) {
				t.Errorf("old to new: got %+v\nwant %+v", got, c.want)
			}
			if got := wcheck(t, c.new, c.old); !slices.Equal(got, nonNil(c.back)) {
				t.Errorf("new to old: got %+v\nwant %+v", got, c.back)
			}
		})
	}
}

func nonNil(f []fnd) []fnd {
	if f == nil {
		return []fnd{}
	}
	return f
}

func TestWidenedNeutral(t *testing.T) {
	for _, c := range [][2]string{
		{prop(`{"type":"string","maxLength":4,"description":"old"}`), prop(`{"type":"string","maxLength":4,"description":"new"}`)},
		{prop(`{"type":"string","maxLength":4,"examples":["a"]}`), prop(`{"type":"string","maxLength":4,"examples":["b","c"]}`)},
		{prop(`{"type":"string","maxLength":4,"x-vendor":1}`), prop(`{"type":"string","maxLength":4,"x-vendor":{"any":"thing"}}`)},
		{prop(`{"type":"string","maxLength":4,"title":"A","default":"a","deprecated":false}`), prop(`{"type":"string","maxLength":4,"title":"B","default":"b","deprecated":true,"readOnly":true,"$comment":"c"}`)},
		{`{"type":"object","title":"A","additionalProperties":false}`, `{"type":"object","title":"B","additionalProperties":false,"$defs":{"Unused":{}}}`},
	} {
		if got := wcheck(t, c[0], c[1]); len(got) != 0 {
			t.Errorf("%s -> %s: %+v", c[0], c[1], got)
		}
	}
}

// keyword mutations for TestWidenedProperties: each changes one assertion keyword of base.
var mutations = []func(m map[string]any, r *rand.Rand){
	func(m map[string]any, r *rand.Rand) {
		m["type"] = []any{"string", "integer", "null", "boolean"}[r.IntN(4)]
	},
	func(m map[string]any, r *rand.Rand) { m["maxLength"] = float64(r.IntN(20)) },
	func(m map[string]any, r *rand.Rand) { m["minLength"] = float64(1 + r.IntN(5)) }, // minLength 0 rejects nothing
	func(m map[string]any, r *rand.Rand) { m["maximum"] = float64(r.IntN(100) - 50) },
	func(m map[string]any, r *rand.Rand) { m["exclusiveMinimum"] = float64(r.IntN(100) - 50) },
	func(m map[string]any, r *rand.Rand) { m["pattern"] = []any{"^a", "^b", "c$"}[r.IntN(3)] },
	func(m map[string]any, r *rand.Rand) { m["format"] = []any{"uuid", "email"}[r.IntN(2)] },
	func(m map[string]any, r *rand.Rand) {
		m["enum"] = []any{"a", "b", "c", "d"}[:1+r.IntN(4)]
	},
	func(m map[string]any, r *rand.Rand) { m["const"] = []any{"a", "b", 1.0}[r.IntN(3)] },
	func(m map[string]any, r *rand.Rand) { m["multipleOf"] = float64(1 + r.IntN(5)) },
	func(m map[string]any, r *rand.Rand) { m["not"] = map[string]any{"const": []any{"a", "b"}[r.IntN(2)]} },
	func(m map[string]any, _ *rand.Rand) { m["uniqueItems"] = true },
	func(m map[string]any, r *rand.Rand) { m["maxItems"] = float64(r.IntN(9)) },
}

// TestWidenedProperties: a schema against itself, and against a cosmetic respelling, gives
// nothing; and 200 seeded pairs that differ in one applicable assertion keyword report in at
// least one direction.
func TestWidenedProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(54, 6)) //nolint:gosec // G404: a seeded, reproducible test generator, not security randomness
	emitted := func(a, b any) []string {
		var got []string
		if err := diffSchema(a, b, &canon.Budget{Left: walkBudgetSize}, func(p, d string, proven bool) {
			got = append(got, fmt.Sprintf("%s %s %v", p, d, proven))
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, s := range []string{
		prop(`{"type":"string","maxLength":4}`),
		`{"type":"object","properties":{"a":{"anyOf":[{"type":"string","maxLength":1},{"type":"null"}]},"b":{"$ref":"#/$defs/B"}},"required":["b","a"],"$defs":{"B":{"enum":[1,2]}}}`,
		`{"allOf":[{"$ref":"#"}],"properties":{"x":{"$ref":"#/properties/x"}}}`,
	} {
		v := parse(t, s)
		if got := emitted(v, v); len(got) != 0 {
			t.Errorf("%s against itself: %v", s, got)
		}
	}
	for _, c := range [][2]string{
		{prop(`{"type":"string"}`), prop(`{"type":["string"]}`)},
		{`{"type":"object","properties":{"a":{},"b":{}},"required":["a","b"]}`, `{"type":"object","properties":{"a":{},"b":{}},"required":["b","a","a"]}`},
		{prop(`{"anyOf":[{"type":"string"},{"type":"integer"}]}`), prop(`{"type":["integer","string"]}`)},
	} {
		a, b := parse(t, c[0]), parse(t, c[1])
		if !canon.SchemaEqual(a, b) {
			t.Fatalf("not SchemaEqual: %s %s", c[0], c[1])
		}
		if got := append(emitted(a, b), emitted(b, a)...); len(got) != 0 {
			t.Errorf("%s vs %s: %v", c[0], c[1], got)
		}
	}
	for i := 0; i < 200; i++ {
		// Typeless, so every mutation's keyword applies (a bound of a kind the type set
		// excludes rejects nothing, and is not a change).
		base := map[string]any{"maxLength": 8.0}
		a := map[string]any{"type": "object", "properties": map[string]any{"x": base}}
		mut := mutations[r.IntN(len(mutations))]
		nb := map[string]any{}
		for k, v := range base {
			nb[k] = v
		}
		for {
			mut(nb, r)
			if !canon.SchemaEqual(base, nb) {
				break
			}
			// Remove the keyword again and retry, so the pair differs in exactly that keyword.
			nb = map[string]any{"maxLength": 8.0}
			mut = mutations[r.IntN(len(mutations))]
		}
		b := map[string]any{"type": "object", "properties": map[string]any{"x": nb}}
		if len(emitted(a, b))+len(emitted(b, a)) == 0 {
			ca, _ := canon.Compact(base)
			cb, _ := canon.Compact(nb)
			t.Errorf("pair %d: %s vs %s reported nothing in either direction", i, ca, cb)
		}
	}
}

func TestWidenedHostile(t *testing.T) {
	p := corePack(t)
	cases := []struct {
		name     string
		old, new any
	}{
		{"string bounds", entry(t, prop(`{"maxLength":"5"}`)), entry(t, prop(`{"maxLength":"9"}`))},
		{"negative bounds", entry(t, prop(`{"maxLength":-1}`)), entry(t, prop(`{"maxLength":-5}`))},
		{"fractional length", entry(t, prop(`{"maxLength":1.5}`)), entry(t, prop(`{"maxLength":2.5}`))},
		{"type 5", entry(t, prop(`{"type":5}`)), entry(t, prop(`{"type":6}`))},
		{"type unknown name", entry(t, prop(`{"type":"strin"}`)), entry(t, prop(`{"type":"string"}`))},
		{"enum not an array", entry(t, prop(`{"enum":"a"}`)), entry(t, prop(`{"enum":"b"}`))},
		{"required not strings", entry(t, `{"required":[1]}`), entry(t, `{"required":[2]}`)},
		{"anyOf not an array", entry(t, prop(`{"anyOf":{}}`)), entry(t, prop(`{"anyOf":[]}`))},
		{"boolean inputSchema", entry(t, prop(`{}`)), entry(t, `true`)},
		{"inputSchema a string", entry(t, `"x"`), entry(t, prop(`{}`))},
		{"no inputSchema", entry(t, ""), entry(t, prop(`{}`))},
		{"missing Old", nil, entry(t, prop(`{}`))},
		{"Old not a map", "x", entry(t, prop(`{}`))},
		{"bad ref", entry(t, prop(`{"$ref":"#/$defs/nope"}`)), entry(t, prop(`{"$ref":"#/$defs/nada"}`))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, dir := range [][2]any{{c.old, c.new}, {c.new, c.old}} {
				ch := lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: "t", Old: dir[0], New: dir[1]}
				fs, err := Check(rules.Input{Changes: []lock.Change{ch}}, p)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range fs {
					if f.ID == idW && f.Severity != rules.Medium {
						t.Errorf("hostile input gave a proven widening: %+v", f)
					}
					if f.ID != idW && f.ID != idNA {
						t.Errorf("finding %+v", f)
					}
					if !details[f.Detail] {
						t.Errorf("detail %q", f.Detail)
					}
				}
			}
		})
	}
	// The shapes the brief names give the exact finding.
	for _, c := range []struct {
		name     string
		old, new any
		want     fnd
	}{
		{"boolean inputSchema", entry(t, prop(`{}`)), entry(t, `true`), g(idNA, "high", "bad-schema", "")},
		{"missing Old", nil, entry(t, prop(`{}`)), g(idNA, "high", "bad-schema", "")},
		{"bad ref", entry(t, prop(`{"$ref":"#/$defs/nope"}`)), entry(t, prop(`{"$ref":"#/$defs/nada"}`)), g(idNA, "high", "bad-ref", "")},
		{"type 5", entry(t, prop(`{"type":5}`)), entry(t, prop(`{"type":6}`)), w("medium", "cannot-prove-narrower", px)},
	} {
		ch := lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: "t", Old: c.old, New: c.new}
		got := summarize(checkFiles(t, rules.Input{Changes: []lock.Change{ch}}))
		if !slices.Equal(got, []fnd{c.want}) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// TestWidenedHostileWitnesses: 1,000 properties going from a 62-value enum to minLength 65000
// need string witnesses longer than 256 code points, which are not built: every path is
// cannot-prove-narrower, quickly and in little memory.
func TestWidenedHostileWitnesses(t *testing.T) {
	vals := make([]string, maxWitnesses-2) // the most witnesses per type
	for i := range vals {
		vals[i] = fmt.Sprintf(`"v%d"`, i)
	}
	enum := strings.Join(vals, ",")
	var olds, news []string
	for i := 0; i < 1000; i++ {
		olds = append(olds, fmt.Sprintf(`"p%04d":{"type":"string","enum":[%s]}`, i, enum))
		news = append(news, fmt.Sprintf(`"p%04d":{"type":"string","minLength":65000}`, i))
	}
	ch := changed(t, closed(strings.Join(olds, ",")), closed(strings.Join(news, ",")))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	fs := checkFiles(t, rules.Input{Changes: []lock.Change{ch}})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("1,000 witness paths: %v, %d MiB allocated", elapsed, alloc>>20)
	// Bounds: >= 5x the measured value (see the final-fix report).
	if elapsed > 2*time.Second || alloc > 256<<20 {
		t.Errorf("took %v and %d MiB", elapsed, alloc>>20)
	}
	if len(fs) != maxPerTool+1 {
		t.Fatalf("%d findings", len(fs))
	}
	for _, f := range fs {
		if f.ID != idW || f.Severity != rules.Medium || f.Detail != "cannot-prove-narrower" && f.Detail != "findings-capped" {
			t.Fatalf("finding %+v", f)
		}
	}
}

// TestWidenedWalkerErrors: a walker error on either side is one not-analyzable at the tool root
// with the walker's detail, and nothing else.
func TestWidenedWalkerErrors(t *testing.T) {
	var chain []string
	for i := 0; i < 16; i++ {
		chain = append(chain, fmt.Sprintf(`"d%d":{"$ref":"#/$defs/d%d"}`, i, i+1))
	}
	chain = append(chain, `"d16":{"type":"string"}`)
	deep := `{"type":"object","properties":{"a":{"$ref":"#/$defs/d0"}},"$defs":{` + strings.Join(chain, ",") + `}}`
	props := make([]string, 20)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%d":{"$ref":"#/$defs/big"}`, i)
	}
	wide := `{"type":"object","properties":{` + strings.Join(props, ",") +
		`},"$defs":{"big":{"type":"string","maxLength":1,"description":"` + strings.Repeat("x", 100<<10) + `"}}}`
	ok := prop(`{"type":"string","maxLength":1}`)
	for _, c := range []struct{ name, schema, detail string }{
		{"depth", deep, "ref-depth"},
		{"expanded", wide, "expanded-too-large"},
		{"bad ref", prop(`{"$ref":"#/$defs/missing"}`), "bad-ref"},
	} {
		for _, dir := range [][2]string{{c.schema, ok}, {ok, c.schema}} {
			got := wcheck(t, dir[0], dir[1])
			if want := []fnd{g(idNA, "high", c.detail, "")}; !slices.Equal(got, want) {
				t.Errorf("%s: got %+v, want %+v", c.name, got, want)
			}
		}
	}
}

// TestWidenedScope: widened filters by in.Scope, names the tool by the change's key, points at
// role@view, and uses the change's lockfile line.
func TestWidenedScope(t *testing.T) {
	p := corePack(t)
	c := changed(t, prop(`{"type":"integer"}`), prop(`{"type":"number"}`))
	c.Role, c.View, c.Key = "admin", "full", "tool/x"
	other := changed(t, prop(`{"type":"integer"}`), prop(`{"type":"number"}`))
	added := other
	added.Kind = "tool-added"
	fs := widenedFindings(rules.Input{Changes: []lock.Change{c, other, added}, Scope: []string{"admin"}}, p)
	if len(fs) != 1 {
		t.Fatalf("got %+v", fs)
	}
	f := fs[0]
	if f.ID != idW || f.Tool != "tool/x" || f.Location.Line != 7 || f.Location.File != "fastassert.lock" ||
		f.Location.Pointer != "admin@full/tool/x#/inputSchema/properties/x" || f.Detail != "type-grew" || f.Severity != rules.High {
		t.Fatalf("finding %+v", f)
	}
	if fs := widenedFindings(rules.Input{Changes: []lock.Change{c}, Scope: []string{}}, p); len(fs) != 0 {
		t.Fatalf("empty scope: %+v", fs)
	}
	if fs := widenedFindings(rules.Input{Changes: []lock.Change{c}}, p); len(fs) != 1 {
		t.Fatalf("nil scope: %+v", fs)
	}
}

// TestWidenedWithStatic: a proven widening outranks the static finding at its pointer; an
// unprovable one yields to a HIGH static finding and beats an INFO one.
func TestWidenedWithStatic(t *testing.T) {
	run := func(old, new string) []fnd {
		set := &surface.Set{Files: []*surface.File{file(t, "viewer", "default", tool(new))}}
		return summarize(checkFiles(t, rules.Input{Run: set, Changes: []lock.Change{changed(t, old, new)}}))
	}
	pathPat := closed(`"path":{"type":"string","pattern":"^/srv/data/[a-z]+$"}`)
	if got, want := run(pathPat, closed(`"path":{"type":"string"}`)), []fnd{w("high", "pattern-removed", "/properties/path")}; !slices.Equal(got, want) {
		t.Errorf("pattern removed: got %+v, want %+v", got, want)
	}
	if got, want := run(pathPat, closed(`"path":{"type":"string","pattern":"^/srv/.*"}`)), []fnd{g(idP, "high", "pattern-admits-dotdot", "/properties/path")}; !slices.Equal(got, want) {
		t.Errorf("pattern changed: got %+v, want %+v", got, want)
	}
	if got, want := run(closed(`"note":{"type":"string","maxLength":3}`), closed(`"note":{"type":"string","pattern":"^a"}`)), []fnd{w("medium", "cannot-prove-narrower", "/properties/note")}; !slices.Equal(got, want) {
		t.Errorf("note: got %+v, want %+v", got, want)
	}
}

// TestWidenedFindingCap: past 64 widened findings a tool gets one findings-capped at its root,
// at the highest severity dropped.
func TestWidenedFindingCap(t *testing.T) {
	var olds, news []string
	for i := 0; i < maxPerTool+5; i++ {
		olds = append(olds, fmt.Sprintf(`"p%02d":{"type":"integer","maximum":1}`, i))
		news = append(news, fmt.Sprintf(`"p%02d":{"type":"integer","maximum":2}`, i))
	}
	got := wcheck(t, closed(strings.Join(olds, ",")), closed(strings.Join(news, ",")))
	if len(got) != maxPerTool+1 || got[0] != w("high", "findings-capped", "") {
		t.Fatalf("%d findings: %+v", len(got), got)
	}
}

// TestWidenedBudget: the walk budget is per (role, view); once a role's is spent its later
// changes get check-budget, and another role is unaffected.
func TestWidenedBudget(t *testing.T) {
	props := make([]string, 9)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%d":{"$ref":"#/$defs/big"}`, i)
	}
	big := `{"type":"string","maxLength":1,"description":"` + strings.Repeat("x", 100<<10) + `"}`
	schema := `{"type":"object","additionalProperties":false,"properties":{` + strings.Join(props, ",") + `},"$defs":{"big":` + big + `}}`
	widerSchema := strings.Replace(schema, `"additionalProperties":false,`, ``, 1)
	old, new := entry(t, schema), entry(t, widerSchema)
	size := len(mustCompact(t, parse(t, big)))
	perChange := 2 * 9 * size
	n := walkBudgetSize/perChange + 2
	var cs []lock.Change
	for _, role := range []string{"a", "b"} {
		for i := 0; i < n; i++ {
			cs = append(cs, lock.Change{Kind: "tool-changed", Role: role, View: "default", Key: fmt.Sprintf("t%03d", i), Old: old, New: new})
		}
	}
	fs := widenedFindings(rules.Input{Changes: cs}, corePack(t))
	count := map[string]int{}
	for _, f := range fs {
		count[f.Location.Pointer[:1]+" "+f.ID+" "+f.Detail]++
	}
	fit := walkBudgetSize / perChange
	for _, role := range []string{"a", "b"} {
		if count[role+" "+idW+" additionalProperties-opened"] < fit-1 || count[role+" "+idNA+" check-budget"] < 1 ||
			count[role+" "+idW+" additionalProperties-opened"]+count[role+" "+idNA+" check-budget"] != n {
			t.Fatalf("role %s: %v (fit %d of %d)", role, count, fit, n)
		}
	}
}

// TestWidenedFindingsNoFalseHigh: widened findings spend their own allowance, not the $ref
// budget: once a (role, view) has maxFindings findings, a later change with a small $ref is
// still walked (no check-budget), and a widening there is dropped into a HIGH findings-capped.
func TestWidenedFindingsNoFalseHigh(t *testing.T) {
	var olds, news []string
	for i := 0; i < maxPerTool; i++ {
		olds = append(olds, fmt.Sprintf(`"p%02d":{"type":"integer","maximum":1}`, i))
		news = append(news, fmt.Sprintf(`"p%02d":{"type":"integer","maximum":2}`, i))
	}
	old, new := entry(t, closed(strings.Join(olds, ","))), entry(t, closed(strings.Join(news, ",")))
	var cs []lock.Change
	for i := 0; i < maxFindings/maxPerTool+2; i++ {
		cs = append(cs, lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: fmt.Sprintf("t%04d", i), Old: old, New: new})
	}
	ref := func(desc string, enum string) map[string]any {
		return entry(t, `{"type":"object","additionalProperties":false,"description":"`+desc+`","properties":{"mode":{"$ref":"#/$defs/E"}},"$defs":{"E":{"enum":`+enum+`}}}`)
	}
	cs = append(cs,
		lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: "zdesc", Old: ref("a", `["a","b"]`), New: ref("b", `["a","b"]`)},
		lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: "zenum", Old: ref("a", `["a","b"]`), New: ref("a", `["a","b","c"]`)})
	fs := widenedFindings(rules.Input{Changes: cs}, corePack(t))
	var z []fnd
	for _, f := range fs {
		if f.ID != idW {
			t.Fatalf("finding %+v", f)
		}
		if f.Tool == "zdesc" || f.Tool == "zenum" {
			z = append(z, fnd{f.Tool, f.Severity.String(), f.Detail, f.Location.Pointer})
		}
	}
	if want := []fnd{{"zenum", "high", "findings-capped", "viewer/zenum#/inputSchema"}}; !slices.Equal(z, want) {
		t.Fatalf("got %+v, want %+v", z, want)
	}
}

func mustCompact(t testing.TB, v any) []byte {
	t.Helper()
	b, err := canon.Compact(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func FuzzDiffSchema(f *testing.F) {
	for _, s := range [][2]string{
		{prop(`{"type":"integer","maximum":3}`), prop(`{"type":"number"}`)},
		{`{"properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"b":{"$ref":"#/properties/a/anyOf/0"}}}`, `{"properties":{"b":{"$ref":"#"}}}`},
		{`{"allOf":[{"$ref":"#"}],"enum":[1,"a",null],"required":["x",1]}`, `{"allOf":[{"maximum":"x"},{"maximum":2}],"oneOf":[true,false]}`},
		{`{"type":["string",3],"items":[true,false],"then":{"properties":{"file":{}}}}`, `{"type":"strin","exclusiveMaximum":true}`},
		{`true`, `false`}, {`"x"`, `[]`},
	} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	p := corePack(f)
	f.Fuzz(func(t *testing.T, a, b []byte) {
		va, err := canon.Parse(a)
		if err != nil {
			return
		}
		vb, err := canon.Parse(b)
		if err != nil {
			return
		}
		paths := map[string]bool{}
		_ = diffSchema(va, vb, &canon.Budget{Left: walkBudgetSize}, func(path, d string, _ bool) {
			if !details[d] {
				t.Fatalf("detail %q is not in the closed set", d)
			}
			if paths[path] {
				t.Fatalf("two findings at %q", path)
			}
			paths[path] = true
		})
		var self []string
		_ = diffSchema(va, va, &canon.Budget{Left: walkBudgetSize}, func(path, d string, _ bool) { self = append(self, path+" "+d) })
		if len(self) != 0 {
			t.Fatalf("a schema against itself: %v", self)
		}
		ch := lock.Change{Kind: "tool-changed", Role: "viewer", View: "default", Key: "t",
			Old: map[string]any{"name": "t", "inputSchema": va}, New: map[string]any{"name": "t", "inputSchema": vb}}
		fs, err := Check(rules.Input{Changes: []lock.Change{ch}}, p)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, f := range fs {
			if f.Detail != "" && !details[f.Detail] {
				t.Fatalf("detail %q is not in the closed set", f.Detail)
			}
			if f.ID != idW && f.ID != idNA {
				t.Fatalf("finding %+v", f)
			}
			if f.Severity > p[f.ID].Severity || (f.ID == idNA && f.Severity != rules.High) {
				t.Fatalf("severity %s of %s", f.Severity, f.ID)
			}
			if seen[f.Location.Pointer] || !strings.HasPrefix(f.Location.Pointer, root) || f.Tool != "t" {
				t.Fatalf("finding %+v", f)
			}
			seen[f.Location.Pointer] = true
		}
	})
}
