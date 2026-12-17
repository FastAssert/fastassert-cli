package canon

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// walk runs WalkSchema and counts visits per pointer.
func walk(t *testing.T, schema string) (map[string]int, []string, error) {
	t.Helper()
	visits := map[string]int{}
	unfollowed, err := WalkSchema(mustParse(t, schema), func(ptr string, _ map[string]any) error {
		visits[ptr]++
		return nil
	})
	return visits, unfollowed, err
}

func TestWalkResolvesDefs(t *testing.T) {
	visits, unfollowed, err := walk(t, `{
		"properties": {
			"a": {"$ref": "#/$defs/s"},
			"b": {"$ref": "#/$defs/a~1b"},
			"c": {"$ref": "#/$defs/a%20b"},
			"d": {"$ref": "#/allOf/0"},
			"e": {"$ref": "#"}
		},
		"allOf": [{"type": "object"}],
		"$defs": {"s": {"type": "string"}, "a/b": {"type": "integer"}, "a b": {"type": "boolean"}}
	}`)
	if err != nil || len(unfollowed) != 0 {
		t.Fatalf("err %v, unfollowed %v", err, unfollowed)
	}
	// Each pointer is reported once, however many refs reach it ("#" back to the root included).
	for ptr, want := range map[string]int{
		"": 1, "/properties/a": 1, "/$defs/s": 1, "/$defs/a~1b": 1, "/$defs/a b": 1, "/allOf/0": 1,
	} {
		if visits[ptr] != want {
			t.Errorf("visits[%q] = %d, want %d (all: %v)", ptr, visits[ptr], want, visits)
		}
	}
}

// TestWalkNestedIDBase: inside a subschema with its own $id, "#/..." resolves against that
// subschema, not the document root (the D2 golden case keeps such $id for this reason). The
// root has no $defs/flag, so resolving against the root would be ErrBadRef.
func TestWalkNestedIDBase(t *testing.T) {
	_, _, err := walk(t, `{
		"properties": {"opts": {
			"$id": "https://example.com/opts",
			"$defs": {"flag": {"type": "boolean"}},
			"properties": {"f": {"$ref": "#/$defs/flag"}}
		}}
	}`)
	if err != nil {
		t.Fatalf("ref resolved against the wrong base: %v", err)
	}
}

// TestWalkFragmentIDIsNotBase: a fragment-only $id ("#node", draft-07 anchors) does not change
// the base for "#/..." pointers. Only the root has $defs/x, so the wrong base is ErrBadRef.
func TestWalkFragmentIDIsNotBase(t *testing.T) {
	_, _, err := walk(t, `{
		"properties": {"n": {"$id": "#node", "properties": {"p": {"$ref": "#/$defs/x"}}}},
		"$defs": {"x": {"type": "string"}}
	}`)
	if err != nil {
		t.Fatalf("fragment-only $id became a base: %v", err)
	}
}

func TestWalkRecursiveTerminates(t *testing.T) {
	_, _, err := walk(t, `{
		"$ref": "#/$defs/node",
		"$defs": {"node": {"type": "object", "properties": {
			"children": {"type": "array", "items": {"$ref": "#/$defs/node"}},
			"next": {"$ref": "#/$defs/node"}
		}}}
	}`)
	if err != nil {
		t.Fatalf("recursive schema: %v", err)
	}
}

func refChain(n int) string {
	var b strings.Builder
	b.WriteString(`{"$ref":"#/$defs/d0","$defs":{`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		if i == n-1 {
			fmt.Fprintf(&b, `"d%d":{"type":"string"}`, i)
		} else {
			fmt.Fprintf(&b, `"d%d":{"$ref":"#/$defs/d%d"}`, i, i+1)
		}
	}
	b.WriteString(`}}`)
	return b.String()
}

// TestWalkReportsEachPointerOnce: a target reached by many refs is reported once, so rules
// built on the walker do not emit duplicate findings.
func TestWalkReportsEachPointerOnce(t *testing.T) {
	visits, _, err := walk(t, `{"properties":{"a":{"$ref":"#/$defs/s"},"b":{"$ref":"#/$defs/s"},"c":{"$ref":"#/$defs/s"}},"$defs":{"s":{"properties":{"x":{"type":"string"}}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for ptr, n := range visits {
		if n != 1 {
			t.Errorf("%q reported %d times", ptr, n)
		}
	}
	if visits["/$defs/s/properties/x"] != 1 {
		t.Fatalf("visits %v", visits)
	}
}

func TestWalkDepthLimit(t *testing.T) {
	if _, _, err := walk(t, refChain(MaxRefDepth)); err != nil {
		t.Fatalf("a chain of %d refs: %v", MaxRefDepth, err)
	}
	if _, _, err := walk(t, refChain(MaxRefDepth+1)); !errors.Is(err, ErrRefDepth) || !strings.Contains(err.Error(), fmt.Sprint(MaxRefDepth)) {
		t.Fatalf("a chain of %d refs: err %v, want ErrRefDepth naming the limit", MaxRefDepth+1, err)
	}
}

// TestWalkFanOutStopsFast: 10 levels, each referencing the next four times, is about a million
// paths within the depth limit. The byte budget must stop it after a bounded number of visits.
func TestWalkFanOutStopsFast(t *testing.T) {
	const levels = 10
	var b strings.Builder
	b.WriteString(`{"$ref":"#/$defs/d0","$defs":{`)
	for i := 0; i < levels; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		if i == levels-1 {
			fmt.Fprintf(&b, `"d%d":{"type":"string"}`, i)
			continue
		}
		r := fmt.Sprintf(`{"$ref":"#/$defs/d%d"}`, i+1)
		fmt.Fprintf(&b, `"d%d":{"properties":{"a":%s,"b":%s,"c":%s,"d":%s}}`, i, r, r, r, r)
	}
	b.WriteString(`}}`)

	calls := 0
	start := time.Now()
	_, err := WalkSchema(mustParse(t, b.String()), func(string, map[string]any) error {
		calls++
		return nil
	})
	if !errors.Is(err, ErrExpandedTooLarge) {
		t.Fatalf("err %v, want ErrExpandedTooLarge", err)
	}
	// Every followed ref costs at least 16 bytes of budget and leads to at most 5 visits.
	if limit := MaxExpandedBytes / 16 * 5; calls > limit {
		t.Fatalf("%d visits before stopping, want at most %d", calls, limit)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestWalkAnchorAndRemoteNotFollowed(t *testing.T) {
	_, unfollowed, err := walk(t, `{
		"properties": {
			"a": {"$ref": "#node"},
			"b": {"$ref": "https://example.com/schema.json"},
			"c": {"$ref": "other.json#/x"}
		},
		"$defs": {"n": {"$anchor": "node", "type": "string"}}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"#node": true, "https://example.com/schema.json": true, "other.json#/x": true}
	if len(unfollowed) != len(want) {
		t.Fatalf("unfollowed = %q", unfollowed)
	}
	for _, u := range unfollowed {
		if !want[u] {
			t.Fatalf("unexpected unfollowed %q", u)
		}
	}
}

func TestWalkBadPointer(t *testing.T) {
	for _, ref := range []string{"#/$defs/missing", "#/$defs/a~2b", "#/$defs/%zz", "#/allOf/x", "#/allOf/5", "#/$defs/s/type/x"} {
		_, _, err := walk(t, `{"properties":{"p":{"$ref":"`+ref+`"}},"allOf":[{}],"$defs":{"s":{"type":"string"}}}`)
		if !errors.Is(err, ErrBadRef) {
			t.Errorf("%s: err %v, want ErrBadRef", ref, err)
		}
	}
}

func TestWalkCallbackErrorStops(t *testing.T) {
	stop := errors.New("stop")
	_, err := WalkSchema(mustParse(t, `{"properties":{"a":{},"b":{}}}`), func(string, map[string]any) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("err %v, want the callback's error", err)
	}
}

func TestWalkIgnoresNonSchemaValues(t *testing.T) {
	visits, _, err := walk(t, `{"properties":{"type":{"type":"string"},"x":true},"enum":[{"$ref":"#/nowhere"}],"items":[{"type":"string"},false]}`)
	if err != nil {
		t.Fatalf("enum values are not schemas and must not be followed: %v", err)
	}
	if visits["/properties/type"] != 1 || visits["/items/0"] != 1 {
		t.Fatalf("visits %v", visits)
	}
}
