package schemarule

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// handleObj is a closed object holding a kind sibling (KIND, a schema) and a string named name,
// bounded by maxLength so that once it leaves the path class it gives no finding. req is the
// object's required list (JSON), or "" for none.
func handleObj(kind, name, req string) string {
	s := `{"type":"object","additionalProperties":false,"properties":{"kind":` + kind +
		`,"` + name + `":{"type":"string","maxLength":64}}`
	if req != "" {
		s += `,"required":` + req
	}
	return s + "}"
}

// handle is a tool t whose one property handle is handleObj.
func handle(kind, name, req string) string {
	return tool(closed(`"handle":` + handleObj(kind, name, req)))
}

const hp = "/properties/handle/properties/path"

func pHigh(path string) fnd { return g(idP, "high", "no-pattern", path) }

// TestInDocumentAddress (cli#21, B23, F1): a path that addresses something inside an open
// document (a scene node) is not a file path. (a) the token before a last token "path" is in
// inDocument (object_path); (b) a bare path/paths beside a required kind sibling that pins one
// inDocument string. Everything else stays HIGH (Review focus 1, 2 and 4).
func TestInDocumentAddress(t *testing.T) {
	obj := `{"const":"object","type":"string"}`
	req := `["kind"]`
	kInfo := g(idU, "info", "", "/properties/handle/properties/kind") // an unbounded kind is a plain string
	destructive := func(schema string) string {
		return `{"name":"t","annotations":{"destructiveHint":true},"inputSchema":` + schema + `}`
	}
	cases := []struct {
		name string
		tool string
		want []fnd
	}{
		// (b) moves out of the path class.
		{"kind const", handle(obj, "path", req), nil},
		{"kind one-value enum", handle(`{"enum":["object"]}`, "path", req), nil},
		{"kind const any case", handle(`{"const":"Object"}`, "path", req), nil},
		{"name Path", handle(obj, "Path", req), nil},
		{"kind under allOf", handle(`{"allOf":[{"const":"object"}]}`, "path", req), nil},
		{"kind through a ref", tool(`{"type":"object","additionalProperties":false,"properties":{"handle":` +
			handleObj(`{"$ref":"#/$defs/K"}`, "path", req) + `},"$defs":{"K":{"const":"object"}}}`), nil},
		{"required through the holder's allOf", tool(closed(`"handle":{"type":"object","additionalProperties":false,"allOf":[{"required":["kind"]}],"properties":{"kind":` + obj +
			`,"path":{"type":"string","maxLength":64}}}`)), nil},
		// Stated limit (B23): kind and path inside one allOf part, required in another: the
		// holder is that part, which lacks required, so the path stays HIGH (the safe side).
		{"kind in another allOf part", tool(closed(`"handle":{"allOf":[` + handleObj(obj, "path", "") + `,{"required":["kind"]}]}`)),
			[]fnd{pHigh("/properties/handle/allOf/0/properties/path")}},
		{"paths items", tool(closed(`"handle":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":` + obj +
			`,"paths":{"type":"array","maxItems":4,"items":{"type":"string","maxLength":64}}}}`)), nil},
		// The 3D server's shape, copied from its lock: an open branch object, path unbounded, so
		// it is judged like any other string: INFO.
		{"lock shape", tool(closed(`"targets":{"type":"array","maxItems":8,"items":{"anyOf":[{"properties":{"kind":{"const":"object","type":"string"},"name":{"type":"string"},"path":{"type":"string"}},"required":["kind"],"type":"object"},{"type":"integer","minimum":0,"maximum":9}]}}`)),
			[]fnd{
				g(idU, "info", "", "/properties/targets/items/anyOf/0/properties/name"),
				g(idU, "info", "", "/properties/targets/items/anyOf/0/properties/path"),
			}},
		// On a destructive tool an unbounded address is MEDIUM destructive-hint.
		{"destructive", destructive(closed(`"handle":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":` + obj + `,"path":{"type":"string"}}}`)),
			[]fnd{g(idU, "medium", "destructive-hint", hp)}},
		// (a) moves out of the path class.
		{"object_path", tool(closed(`"object_path":{"type":"string","maxLength":64}`)), nil},
		{"objectPath", tool(closed(`"objectPath":{"type":"string","maxLength":64}`)), nil},
		{"object_paths items", tool(closed(`"object_paths":{"type":"array","maxItems":4,"items":{"type":"string","maxLength":64}}`)), nil},
		{"object_path nested", tool(closed(`"tag":{"type":"object","additionalProperties":false,"properties":{"object_path":{"type":"string","maxLength":64}}}`)), nil},

		// Focus 2: a real file beside a kind, or a kind that does not pin one inDocument string.
		{"kind not required", handle(obj, "path", ""), []fnd{pHigh(hp)}},
		{"required names path only", handle(obj, "path", `["path"]`), []fnd{pHigh(hp)}},
		{"type sibling", tool(closed(`"handle":{"type":"object","additionalProperties":false,"required":["type"],"properties":{"type":` + obj +
			`,"path":{"type":"string","maxLength":64}}}`)), []fnd{pHigh(hp)}},
		{"kind file", handle(`{"const":"file"}`, "path", req), []fnd{pHigh(hp)}},
		{"kind directory", handle(`{"const":"directory"}`, "path", req), []fnd{pHigh(hp)}},
		{"kind two-value enum", handle(`{"enum":["object","file"]}`, "path", req), []fnd{pHigh(hp)}},
		{"kind object_file", handle(`{"const":"object_file"}`, "path", req), []fnd{pHigh(hp)}},
		{"kind object with a space", handle(`{"const":"object "}`, "path", req), []fnd{pHigh(hp)}},
		{"kind typed string only", handle(`{"type":"string"}`, "path", req), []fnd{kInfo, pHigh(hp)}},
		{"output_path beside kind object", handle(obj, "output_path", req), []fnd{pHigh("/properties/handle/properties/output_path")}},
		{"file beside kind object", handle(obj, "file", req), []fnd{pHigh("/properties/handle/properties/file")}},
		// Focus 4: malformed kind siblings and required lists: nothing lowered, no panic.
		{"kind true", handle(`true`, "path", req), []fnd{kInfo, pHigh(hp)}},
		{"kind const 7", handle(`{"const":7}`, "path", req), []fnd{pHigh(hp)}},
		{"kind enum null", handle(`{"enum":[null]}`, "path", req), []fnd{pHigh(hp)}},
		{"kind enum empty", handle(`{"enum":[]}`, "path", req), []fnd{pHigh(hp)}},
		{"required a string", handle(obj, "path", `"kind"`), []fnd{g(idNA, "high", "bad-schema", "/properties/handle"), pHigh(hp)}},
		// Focus 1: real file names near the qualifier.
		{"object_file", tool(closed(`"object_file":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/object_file")}},
		{"object_folder", tool(closed(`"object_folder":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/object_folder")}},
		{"object_directory", tool(closed(`"object_directory":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/object_directory")}},
		{"object_output_path", tool(closed(`"object_output_path":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/object_output_path")}},
		{"element_screenshot_path", tool(closed(`"element_screenshot_path":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/element_screenshot_path")}},
		{"object_filename", tool(closed(`"object_filename":{"type":"string","maxLength":64}`)), []fnd{g(idP, "medium", "file-name", "/properties/object_filename")}},
		// dir is a path only alone or after a dirQualifiers word, as before F1; object is not one.
		{"objects_dir", tool(closed(`"objects_dir":{"type":"string","maxLength":64}`)), nil},
		{"output_dir beside kind object", handle(obj, "output_dir", req), []fnd{pHigh("/properties/handle/properties/output_dir")}},
		{"objective_path", tool(closed(`"objective_path":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/objective_path")}},
		{"path_object", tool(closed(`"path_object":{"type":"string","maxLength":64}`)), nil}, // last token object: never a path
		// Stated limit: shapes outside inDocument stay HIGH.
		{"node_path", tool(closed(`"node_path":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/node_path")}},
		{"XPath", tool(closed(`"XPath":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/XPath")}},
		{"scene_path", tool(closed(`"scene_path":{"type":"string","maxLength":64}`)), []fnd{pHigh("/properties/scene_path")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := checkTools(t, c.tool); !eqFnd(got, c.want) {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func eqFnd(got, want []fnd) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestQualifiedInDocument: name test (a), the dirQualifiers idiom.
func TestQualifiedInDocument(t *testing.T) {
	p := corePack(t)
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"object_path", true}, {"objectPath", true}, {"object_paths", true}, {"OBJECT_PATH", true}, {"object-path", true},
		{"path", false}, {"object", false}, {"object_file", false}, {"object_output_path", false},
		{"path_object", false}, {"objective_path", false}, {"node_path", false}, {"objects_path", false},
		{"", false}, {"_path", false},
	} {
		if got := qualifiedInDocument(c.in, p); got != c.want {
			t.Errorf("qualifiedInDocument(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestInDocumentHostileCost (Review focus 5, TESTING rule 2): a huge non-ASCII kind const is
// never lower-cased or compared at length, and pinnedInDocument is memoised per holder.
// (a) a 1 MiB const beside 5,000 path-named siblings; (b) one $defs holder reached through about
// 2,000 prefixItems, sized to stay under canon's 1 MiB $ref expansion cap so every holder is
// judged; (c) one holder with a 100,000-entry required list (kind last) and 10,000 paths items, so
// that without the per-holder memo every item rescans the list. Each walks
// without error, keeps path-unbounded HIGH where a file path remains, and takes under 1 s.
func TestInDocumentHostileCost(t *testing.T) {
	big := strings.Repeat("é", 1<<19) // 1 MiB of two-byte runes
	var sib strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&sib, `,"p%d_path":{"type":"string"}`, i)
	}
	a := tool(closed(`"handle":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"const":"` + big +
		`"},"path":{"type":"string"},"paths":{"type":"array","items":{"type":"string"}}` + sib.String() + `}}`))

	mid := strings.Repeat("é", 150) // 300 bytes: over the 64-byte bound
	refs := strings.TrimSuffix(strings.Repeat(`{"$ref":"#/$defs/H"},`, 2000), ",")
	b := tool(`{"type":"object","additionalProperties":false,"properties":{"list":{"type":"array","maxItems":2000,"prefixItems":[` + refs +
		`]}},"$defs":{"H":{"type":"object","additionalProperties":false,"required":["kind"],"properties":{"kind":{"const":"` + mid +
		`"},"path":{"type":"string"}}}}}`)

	var reqs, items strings.Builder
	for i := range 100000 {
		fmt.Fprintf(&reqs, `"r%d",`, i)
	}
	items.WriteString(strings.TrimSuffix(strings.Repeat(`{"type":"string"},`, 10000), ","))
	c := tool(closed(`"handle":{"type":"object","additionalProperties":false,"required":[` + reqs.String() + `"kind"],"properties":{"kind":{"const":"object"},` +
		`"paths":{"type":"array","maxItems":10000,"prefixItems":[` + items.String() + `]}}},"out":{"type":"string"},"output_path":{"type":"string"}`))

	for _, c := range []struct{ name, tool string }{{"siblings", a}, {"holders through one ref", b}, {"one holder, long required", c}} {
		t.Run(c.name, func(t *testing.T) {
			best := time.Hour
			var got []fnd
			for range 3 {
				start := time.Now()
				got = checkTools(t, c.tool)
				best = min(best, time.Since(start))
			}
			high := 0
			for _, f := range got {
				if f.ID == idNA {
					t.Fatalf("not-analyzable %+v: the walk did not judge every holder", f)
				}
				if f.ID == idP && f.Sev == "high" {
					high++
				}
			}
			if high == 0 {
				t.Errorf("no path-unbounded HIGH: %+v", got[:min(len(got), 5)])
			}
			if best > time.Second {
				t.Errorf("best of 3 took %v", best)
			}
		})
	}
}
