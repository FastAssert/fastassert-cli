package canon

import (
	"bytes"
	"sort"
)

// Keywords whose values are subschemas, so the walker can tell a keyword from a property name.
var (
	schemaMapKeywords   = map[string]bool{"properties": true, "patternProperties": true, "$defs": true, "definitions": true, "dependentSchemas": true}
	schemaKeywords      = map[string]bool{"items": true, "additionalProperties": true, "additionalItems": true, "not": true, "if": true, "then": true, "else": true, "contains": true, "propertyNames": true, "unevaluatedItems": true, "unevaluatedProperties": true}
	schemaArrayKeywords = map[string]bool{"allOf": true, "anyOf": true, "oneOf": true, "prefixItems": true, "items": true}
)

// SchemaEqual reports whether two JSON Schemas differ only cosmetically, by the closed list in
// D6: type as a string or a one-element array, type arrays as sets, anyOf/oneOf whose branches
// are each only {type: T} as a type array (oneOf only with distinct types and never integer
// with number), and required as a set. Everything else, enum order included, must match
// exactly. A $ref is not equal to the schema it points at.
func SchemaEqual(a, b any) bool {
	ca, errA := Compact(NormalizeSchema(a))
	cb, errB := Compact(NormalizeSchema(b))
	return errA == nil && errB == nil && bytes.Equal(ca, cb)
}

// NormalizeSchema returns a copy of s in the D6 normal form (the cosmetic differences listed on
// SchemaEqual removed); s itself is not changed. Values that are not objects (boolean schemas,
// malformed input) are returned unchanged.
func NormalizeSchema(s any) any {
	m, ok := s.(map[string]any)
	if !ok {
		return s
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch {
		case schemaMapKeywords[k]:
			if sub, ok := v.(map[string]any); ok {
				n := make(map[string]any, len(sub))
				for name, schema := range sub {
					n[name] = NormalizeSchema(schema)
				}
				v = n
			}
		case schemaArrayKeywords[k]:
			if arr, ok := v.([]any); ok {
				n := make([]any, len(arr))
				for i, schema := range arr {
					n[i] = NormalizeSchema(schema)
				}
				v = n
			} else if schemaKeywords[k] {
				v = NormalizeSchema(v)
			}
		case schemaKeywords[k]:
			v = NormalizeSchema(v)
		case k == "type" || k == "required":
			if set, ok := stringSet(v); ok {
				v = set
			}
		}
		out[k] = v
	}
	mergeTypeUnion(out)
	return out
}

// stringSet turns a string or an array of strings into a sorted, de-duplicated array.
func stringSet(v any) ([]any, bool) {
	var ss []string
	switch x := v.(type) {
	case string:
		ss = []string{x}
	case []any:
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			ss = append(ss, s)
		}
	default:
		return nil, false
	}
	sort.Strings(ss)
	out := []any{}
	for i, s := range ss {
		if i == 0 || s != ss[i-1] {
			out = append(out, s)
		}
	}
	return out, true
}

// mergeTypeUnion rewrites an anyOf or oneOf whose branches are each exactly {type: ...} into a
// type array on m, when m has no type of its own.
func mergeTypeUnion(m map[string]any) {
	if _, hasType := m["type"]; hasType {
		return
	}
	_, hasAny := m["anyOf"]
	_, hasOne := m["oneOf"]
	if hasAny == hasOne {
		return // neither, or both
	}
	key := "anyOf"
	if hasOne {
		key = "oneOf"
	}
	branches, ok := m[key].([]any)
	if !ok || len(branches) == 0 {
		return
	}
	var types []any
	seen := map[string]bool{}
	for _, b := range branches {
		bm, ok := b.(map[string]any)
		if !ok || len(bm) != 1 {
			return
		}
		ts, ok := bm["type"].([]any) // a normalised set, unless the input was malformed
		if !ok {
			return
		}
		for _, t := range ts {
			s, ok := t.(string)
			if !ok {
				return
			}
			if seen[s] && key == "oneOf" {
				return // overlapping oneOf branches match nothing; not the same schema
			}
			seen[s] = true
			types = append(types, s)
		}
	}
	if key == "oneOf" && seen["integer"] && seen["number"] {
		return // every integer is a number, so oneOf rejects integers; a type array accepts them
	}
	set, _ := stringSet(types)
	delete(m, key)
	m["type"] = set
}
