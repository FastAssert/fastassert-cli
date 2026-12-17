package canon

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type visit struct {
	Path string
	S    any
}

// instances runs WalkInstances with no shared budget and records every visit in order.
func instances(t *testing.T, schema string) ([]visit, []Unfollowed, error) {
	t.Helper()
	var got []visit
	unfollowed, err := WalkInstances(mustParse(t, schema), nil, func(path string, s any) error {
		got = append(got, visit{path, s})
		return nil
	})
	return got, unfollowed, err
}

func paths(vs []visit) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Path
	}
	return out
}

func TestWalkInstancesUseSite(t *testing.T) {
	got, unfollowed, err := instances(t, `{"properties":{"path":{"$ref":"#/$defs/P"}},"$defs":{"P":{"type":"string"}}}`)
	if err != nil || len(unfollowed) != 0 {
		t.Fatalf("err %v, unfollowed %v", err, unfollowed)
	}
	want := []string{"", "/properties/path", "/properties/path"}
	if !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
	if _, ok := got[1].S.(map[string]any)["$ref"]; !ok {
		t.Errorf("holder not reported first: %v", got[1].S)
	}
	if got[2].S.(map[string]any)["type"] != "string" {
		t.Errorf("target not reported at the use site: %v", got[2].S)
	}
}

// TestWalkInstancesNestedUseSite: subschemas of a ref target take paths under the referring
// schema, and two uses of one $defs entry are each walked at their own path.
func TestWalkInstancesNestedUseSite(t *testing.T) {
	got, _, err := instances(t, `{
		"properties": {
			"a": {"$ref": "#/$defs/O"},
			"b": {"$ref": "#/definitions/O"}
		},
		"$defs": {"O": {"properties": {"x": {"type": "string"}}}},
		"definitions": {"O": {"items": {"type": "string"}}}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", "/properties/a", "/properties/a", "/properties/a/properties/x",
		"/properties/b", "/properties/b", "/properties/b/items"}
	if !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

func TestWalkInstancesPositions(t *testing.T) {
	got, _, err := instances(t, `{
		"properties": {"a/b": {"type": "string"}},
		"patternProperties": {"^x": {"type": "string"}},
		"additionalProperties": {"type": "string"},
		"items": {"type": "string"},
		"prefixItems": [{"type": "string"}],
		"allOf": [{"type": "string"}],
		"anyOf": [{"type": "string"}, {"type": "null"}],
		"oneOf": [{"type": "string"}],
		"dependentSchemas": {"k": {"type": "string"}},
		"unevaluatedProperties": {"type": "string"},
		"unevaluatedItems": false,
		"then": {"type": "string"},
		"else": {"type": "string"},
		"contains": {"type": "string"},
		"additionalItems": {"type": "string"}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"": true, "/properties/a~1b": true, "/patternProperties/^x": true, "/additionalProperties": true,
		"/items": true, "/prefixItems/0": true, "/allOf/0": true, "/anyOf/0": true, "/anyOf/1": true,
		"/oneOf/0": true, "/dependentSchemas/k": true, "/unevaluatedProperties": true,
		"/unevaluatedItems": true, "/then": true, "/else": true, "/contains": true, "/additionalItems": true,
	}
	seen := map[string]bool{}
	for _, p := range paths(got) {
		seen[p] = true
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("visited %v, want %v", seen, want)
	}
}

// TestWalkInstancesTupleItems: draft-07 array-form items are walked by index.
func TestWalkInstancesTupleItems(t *testing.T) {
	got, _, err := instances(t, `{"items":[{"type":"string"},true]}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"", "/items/0", "/items/1"}; !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

func TestWalkInstancesSkipsNonInputs(t *testing.T) {
	got, _, err := instances(t, `{
		"not": {"properties": {"n": {"type": "string"}}},
		"if": {"properties": {"i": {"type": "string"}}},
		"propertyNames": {"type": "string"},
		"$defs": {"d": {"type": "string"}},
		"definitions": {"e": {"type": "string"}}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{""}; !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

// TestWalkInstancesMalformed: keywords with the wrong JSON type are skipped, not errors.
func TestWalkInstancesMalformed(t *testing.T) {
	got, _, err := instances(t, `{
		"properties": [1],
		"patternProperties": "x",
		"items": 3,
		"allOf": {"type": "string"},
		"anyOf": "s",
		"additionalProperties": "yes",
		"prefixItems": {"a": 1},
		"$ref": 7
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{""}; !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

func TestWalkInstancesBoolean(t *testing.T) {
	got, _, err := instances(t, `{"properties":{"p":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Path != "/properties/p" || got[1].S != true {
		t.Fatalf("visits %v", got)
	}
}

func TestWalkInstancesCycle(t *testing.T) {
	got, _, err := instances(t, `{
		"properties": {"tree": {"$ref": "#/$defs/node"}, "self": {"$ref": "#"}},
		"$defs": {"node": {"properties": {"child": {"$ref": "#/$defs/node"}}, "items": {"$ref": "#/$defs/node"}}}
	}`)
	if err != nil {
		t.Fatalf("cycle gave %v", err)
	}
	// The recursive child holder is reported at its use site; the cycle stops there.
	want := []string{"", "/properties/self", "/properties/tree", "/properties/tree",
		"/properties/tree/items", "/properties/tree/properties/child"}
	if !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

func TestWalkInstancesBounds(t *testing.T) {
	// A chain of 17 references: a → d0 → d1 → … → d16.
	var defs []string
	for i := 0; i < 16; i++ {
		defs = append(defs, fmt.Sprintf(`"d%d":{"$ref":"#/$defs/d%d"}`, i, i+1))
	}
	defs = append(defs, `"d16":{"type":"string"}`)
	deep := `{"properties":{"a":{"$ref":"#/$defs/d0"}},"$defs":{` + strings.Join(defs, ",") + `}}`
	if _, _, err := instances(t, deep); !errors.Is(err, ErrRefDepth) {
		t.Errorf("17-deep chain: %v, want ErrRefDepth", err)
	}
	// 16 references are allowed.
	shallow := strings.Replace(deep, `"#/$defs/d0"`, `"#/$defs/d1"`, 1)
	if _, _, err := instances(t, shallow); err != nil {
		t.Errorf("16-deep chain: %v", err)
	}

	if _, _, err := instances(t, fanOut(20, 100<<10)); !errors.Is(err, ErrExpandedTooLarge) {
		t.Errorf("fan-out: %v, want ErrExpandedTooLarge", err)
	}
	if _, _, err := instances(t, fanOut(9, 100<<10)); err != nil {
		t.Errorf("fan-out under 1 MiB: %v", err)
	}

	if _, _, err := instances(t, `{"properties":{"a":{"$ref":"#/nope"}}}`); !errors.Is(err, ErrBadRef) {
		t.Errorf("#/nope: %v, want ErrBadRef", err)
	}

	got, unfollowed, err := instances(t, `{"properties":{"a":{"$ref":"#anchor"},"b":{"$ref":"https://x/y"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Unfollowed{{Path: "/properties/a", Ref: "#anchor"}, {Path: "/properties/b", Ref: "https://x/y"}}
	if !reflect.DeepEqual(unfollowed, want) {
		t.Errorf("unfollowed %v, want %v", unfollowed, want)
	}
	if want := []string{"", "/properties/a", "/properties/b"}; !reflect.DeepEqual(paths(got), want) {
		t.Errorf("paths %q, want %q", paths(got), want)
	}
}

// fanOut is a schema whose n properties each reference one $defs entry of about size bytes.
func fanOut(n, size int) string {
	props := make([]string, n)
	for i := range props {
		props[i] = fmt.Sprintf(`"p%d":{"$ref":"#/$defs/big"}`, i)
	}
	return `{"properties":{` + strings.Join(props, ",") + `},"$defs":{"big":{"type":"string","description":"` +
		strings.Repeat("x", size) + `"}}}`
}

// TestWalkInstancesBudget: the shared budget is charged across calls, and a spent budget is
// ErrBudget (the per-call limit still wins when both are exceeded).
func TestWalkInstancesBudget(t *testing.T) {
	noop := func(string, any) error { return nil }
	small := mustParse(t, fanOut(3, 100<<10)) // about 300 KiB expanded
	b := &Budget{Left: 700 << 10}
	if _, err := WalkInstances(small, b, noop); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if b.Left <= 0 || b.Left >= 700<<10 {
		t.Fatalf("budget not charged: %d", b.Left)
	}
	if _, err := WalkInstances(small, b, noop); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if _, err := WalkInstances(small, b, noop); !errors.Is(err, ErrBudget) {
		t.Fatalf("third call: %v, want ErrBudget", err)
	}
	// Once spent, any followed reference is refused; a schema without one still walks.
	if _, err := WalkInstances(mustParse(t, `{"properties":{"a":{"$ref":"#/$defs/s"}},"$defs":{"s":true}}`), b, noop); !errors.Is(err, ErrBudget) {
		t.Fatalf("spent budget: %v, want ErrBudget", err)
	}
	if _, err := WalkInstances(mustParse(t, `{"properties":{"a":{"type":"string"}}}`), b, noop); err != nil {
		t.Fatalf("no ref on a spent budget: %v", err)
	}
	big := &Budget{Left: 32 << 20}
	if _, err := WalkInstances(mustParse(t, fanOut(20, 100<<10)), big, noop); !errors.Is(err, ErrExpandedTooLarge) {
		t.Fatalf("per-call limit: %v, want ErrExpandedTooLarge", err)
	}
}

func TestWalkInstancesFnError(t *testing.T) {
	stop := errors.New("stop")
	_, err := WalkInstances(mustParse(t, `{"properties":{"a":{"type":"string"}}}`), nil, func(path string, _ any) error {
		if path == "/properties/a" {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatalf("err %v, want stop", err)
	}
}

func TestWalkInstancesNameAsKeyword(t *testing.T) {
	got, _, err := instances(t, `{"properties":{
		"properties": {"type": "string"},
		"items": {"type": "string"},
		"$defs": {"type": "string"},
		"not": {"type": "string"}
	}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", "/properties/$defs", "/properties/items", "/properties/not", "/properties/properties"}
	if !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

func TestNormalizeSchemaExported(t *testing.T) {
	n, err := Compact(NormalizeSchema(mustParse(t, `{"type":"string","required":["b","a","b"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"required":["a","b"],"type":["string"]}`; string(n) != want {
		t.Fatalf("normal form %s, want %s", n, want)
	}
	if !SchemaEqual(mustParse(t, `{"type":"string"}`), mustParse(t, `{"type":["string"]}`)) {
		t.Fatal("SchemaEqual changed")
	}
	if NormalizeSchema(true) != true {
		t.Fatal("boolean schema not returned unchanged")
	}
}

// TestWalkInstancesRefToNonSchema: a $ref that resolves to a value that is not a schema (not
// an object or a boolean) is ErrBadRef, never a silent skip.
func TestWalkInstancesRefToNonSchema(t *testing.T) {
	for _, s := range []string{
		`{"properties":{"a":{"$ref":"#/properties/b/type"},"b":{"type":"string"}}}`,
		`{"properties":{"a":{"$ref":"#/$defs/n"}},"$defs":{"n":5}}`,
		`{"properties":{"a":{"$ref":"#/$defs/arr"}},"$defs":{"arr":[true]}}`,
		`{"properties":{"a":{"$ref":"#/$defs/z"}},"$defs":{"z":null}}`,
	} {
		if _, _, err := instances(t, s); !errors.Is(err, ErrBadRef) {
			t.Errorf("%s: %v, want ErrBadRef", s, err)
		}
	}
	if _, _, err := instances(t, `{"properties":{"a":{"$ref":"#/$defs/f"}},"$defs":{"f":false}}`); err != nil {
		t.Errorf("boolean target: %v", err)
	}
}

// TestWalkInstancesDependencies: draft-07 dependencies values that are schemas are input
// positions, like dependentSchemas; array values (property dependencies) are skipped.
func TestWalkInstancesDependencies(t *testing.T) {
	got, _, err := instances(t, `{"dependencies":{
		"a": {"properties": {"x": {"type": "string"}}},
		"b": ["c"],
		"d": true
	}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", "/dependencies/a", "/dependencies/a/properties/x", "/dependencies/d"}
	if !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
}

// TestWalkInstancesNestedID: a reference inside a schema with its own non-fragment $id
// resolves against that schema, as WalkSchema does.
func TestWalkInstancesNestedID(t *testing.T) {
	got, _, err := instances(t, `{
		"$id": "https://example.com/root",
		"$defs": {"S": {"type": "integer"}},
		"properties": {"n": {
			"$id": "https://example.com/n",
			"$defs": {"S": {"type": "string"}},
			"properties": {"p": {"$ref": "#/$defs/S"}}
		}}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"", "/properties/n", "/properties/n/properties/p", "/properties/n/properties/p"}
	if !reflect.DeepEqual(paths(got), want) {
		t.Fatalf("paths %q, want %q", paths(got), want)
	}
	if got[3].S.(map[string]any)["type"] != "string" {
		t.Fatalf("resolved against the root, not the nested $id: %v", got[3].S)
	}
}
