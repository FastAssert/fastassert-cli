package surface

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
)

var update = flag.Bool("update", false, "regenerate testdata/golden/*.surface.json from *.stdin.json")

var testProducer = Producer{"@fastassert/mcp-test", "0.1.0"}

func raws(pages ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(pages))
	for i, p := range pages {
		out[i] = json.RawMessage(p)
	}
	return out
}

func toolsPage(tools ...string) string { return `{"tools":[` + strings.Join(tools, ",") + `]}` }

func tool(name string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "description": "d"})
	return string(b)
}

func buildTools(pages ...string) (*File, error) {
	return Build(MethodTest, "viewer", "default", "run-1", testProducer, nil, Pages{Tools: raws(pages...)})
}

func wantCode(t *testing.T, err error, code int) *BuildError {
	t.Helper()
	var be *BuildError
	if !errors.As(err, &be) || be.Code != code {
		t.Fatalf("want BuildError{%d}, got %#v", code, err)
	}
	return be
}

func evidenceOf(f *File, rule string) []Evidence {
	var out []Evidence
	for _, e := range f.Evidence {
		if e.RuleID == rule {
			out = append(out, e)
		}
	}
	return out
}

func roundTrips(t *testing.T, f *File) {
	t.Helper()
	b, err := Encode(f)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := Decode(b); err != nil {
		t.Fatalf("Decode(Encode): %v", err)
	}
}

func TestBuildSkipsBadNames(t *testing.T) {
	long := strings.Repeat("a", 129)
	bad := []string{"../../etc/x", "a/b", "x.json", long, ""}
	var items []string
	for _, n := range bad {
		items = append(items, tool(n))
	}
	items = append(items, tool("good_one"), tool("good-two"))
	f, err := buildTools(toolsPage(items...))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Tools) != 2 {
		t.Fatalf("kept %d tools, want 2", len(f.Tools))
	}
	ev := evidenceOf(f, RuleToolNameInvalid)
	if len(ev) != len(bad) {
		t.Fatalf("evidence %v, want %d items", ev, len(bad))
	}
	keys := map[string]bool{}
	for _, e := range ev {
		if e.Kind != "tools" {
			t.Errorf("kind %q", e.Kind)
		}
		keys[e.Key] = true
	}
	for _, k := range []string{"../../etc/x", "a/b", "x.json", long, ""} {
		if !keys[k] {
			t.Errorf("no evidence for %q", k)
		}
	}
	roundTrips(t, f)
}

func TestBuildPromptNameNotChecked(t *testing.T) {
	f, err := Build(MethodTest, "viewer", "default", "run-1", testProducer, nil,
		Pages{Prompts: raws(`{"prompts":[{"name":"code.review"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Prompts) != 1 || len(f.Evidence) != 0 {
		t.Fatalf("prompts %d evidence %v", len(f.Prompts), f.Evidence)
	}
}

func TestBuildMissingOrNonStringName(t *testing.T) {
	for _, page := range []string{
		toolsPage(`{"description":"x"}`),
		toolsPage(`{"name":5}`),
		toolsPage(`{"name":null}`),
		toolsPage(`"str"`),
	} {
		_, err := buildTools(page)
		_ = wantCode(t, err, 3)
	}
	for _, page := range []string{`{"prompts":[{"description":"x"}]}`, `{"prompts":[{"name":7}]}`} {
		_, err := Build(MethodTest, "r", "default", "run", testProducer, nil, Pages{Prompts: raws(page)})
		_ = wantCode(t, err, 3)
	}
	for _, page := range []string{`{"resources":[{"name":"x"}]}`, `{"resources":[{"uri":4}]}`} {
		_, err := Build(MethodTest, "r", "default", "run", testProducer, nil, Pages{Resources: raws(page)})
		_ = wantCode(t, err, 3)
	}
}

func TestBuildPageShapes(t *testing.T) {
	for _, page := range []string{`[]`, `5`, `{}`, `{"tools":{}}`, `{"tools":null}`, `{"tools":[`, `{"tools":[],"tools":[]}`, ``} {
		_, err := buildTools(page)
		_ = wantCode(t, err, 3)
	}
	// unknown keys at page level are ignored
	if _, err := buildTools(`{"tools":[],"_meta":{"a":1}}`); err != nil {
		t.Fatal(err)
	}
	// a role in the server's own entry that disagrees with the file is a data problem
	_, err := buildTools(toolsPage(`{"name":"a","role":"admin"}`))
	_ = wantCode(t, err, 3)
	_, err = buildTools(toolsPage(`{"name":"a","description":5}`))
	_ = wantCode(t, err, 3)
}

func TestBuildKeepsEveryField(t *testing.T) {
	f, err := buildTools(toolsPage(`{"name":"a","title":"T","outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true},"icons":[{"src":"x"}],"_meta":{"k":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Encode(f)
	for _, k := range []string{`"title"`, `"outputSchema"`, `"annotations"`, `"icons"`, `"_meta"`} {
		if !bytes.Contains(b, []byte(k)) {
			t.Errorf("lost %s", k)
		}
	}
}

func TestBuildInvalidInputsArePlainErrors(t *testing.T) {
	cases := []func() (*File, error){
		func() (*File, error) { return Build("bogus", "r", "default", "run", testProducer, nil, Pages{}) },
		func() (*File, error) { return Build(MethodTest, "con", "default", "run", testProducer, nil, Pages{}) },
		func() (*File, error) { return Build(MethodTest, "r", "a/b", "run", testProducer, nil, Pages{}) },
		func() (*File, error) { return Build(MethodTest, "r", "default", "", testProducer, nil, Pages{}) },
		func() (*File, error) { return Build(MethodTest, "r", "default", "run", Producer{}, nil, Pages{}) },
		func() (*File, error) {
			return Build(MethodTest, "r", "default", "run", testProducer, &Server{Name: "s"}, Pages{})
		},
	}
	for i, c := range cases {
		_, err := c()
		var be *BuildError
		if err == nil || errors.As(err, &be) || !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: want a plain ErrInvalid, got %#v", i, err)
		}
	}
}

func TestBuildTruncatesAtRune(t *testing.T) {
	emoji := "\U0001F600"
	desc := strings.Repeat("a", MaxDescription-1) + emoji
	b, _ := json.Marshal(map[string]any{"name": "t", "description": desc})
	f, err := buildTools(toolsPage(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	got := f.Tools[0].(map[string]any)["description"].(string)
	if len(got) != MaxDescription-1 || !utf8.ValidString(got) {
		t.Fatalf("description %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
	ev := evidenceOf(f, RuleDescriptionTruncated)
	if len(ev) != 1 || ev[0].Kind != "tools" || ev[0].Key != "t" {
		t.Fatalf("evidence %v", ev)
	}
	roundTrips(t, f)

	exact := strings.Repeat("a", MaxDescription)
	b, _ = json.Marshal(map[string]any{"name": "t", "description": exact})
	f, err = buildTools(toolsPage(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Evidence) != 0 || len(f.Tools[0].(map[string]any)["description"].(string)) != MaxDescription {
		t.Fatalf("exact-size description changed: %v", f.Evidence)
	}
}

func TestBuildTruncationKinds(t *testing.T) {
	long := strings.Repeat("x", MaxDescription+10)
	mk := func(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }
	f, err := Build(MethodTest, "r", "default", "run", testProducer, nil, Pages{
		Prompts:           raws(`{"prompts":[` + mk(map[string]any{"name": "p", "description": long}) + `]}`),
		ResourceTemplates: raws(`{"resourceTemplates":[` + mk(map[string]any{"uriTemplate": "f:///{x}", "description": long}) + `]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	ev := evidenceOf(f, RuleDescriptionTruncated)
	if len(ev) != 2 || ev[0].Kind != "prompts" || ev[1].Kind != "resources" || ev[1].Key != "f:///{x}" {
		t.Fatalf("evidence %v", ev)
	}
	// an empty key cannot carry the evidence
	_, err = Build(MethodTest, "r", "default", "run", testProducer, nil, Pages{
		Prompts: raws(`{"prompts":[` + mk(map[string]any{"name": "", "description": long}) + `]}`)})
	_ = wantCode(t, err, 3)
}

func TestBuildEvidenceKeyCut(t *testing.T) {
	name := strings.Repeat("\u00e9", 200) // 400 bytes, not a valid tool name
	f, err := buildTools(toolsPage(tool(name)))
	if err != nil {
		t.Fatal(err)
	}
	// cli#128: a long key maps to its cut, "…" and its hash (253 to 256 bytes), not a 256-byte cut.
	k := f.Evidence[0].Key
	if k != EvidenceKey(name) || len(k) < 253 || len(k) > 256 || !utf8.ValidString(k) {
		t.Fatalf("key %d bytes valid=%v", len(k), utf8.ValidString(k))
	}
	name = "a" + strings.Repeat("\U0001F600", 100) // cut lands inside a rune
	f, err = buildTools(toolsPage(tool(name)))
	if err != nil {
		t.Fatal(err)
	}
	if k := f.Evidence[0].Key; k != EvidenceKey(name) || !utf8.ValidString(k) {
		t.Fatalf("key %d bytes valid=%v", len(k), utf8.ValidString(k))
	}
	roundTrips(t, f)
}

func TestBuildDuplicateAcrossPages(t *testing.T) {
	_, err := buildTools(toolsPage(tool("read_file")), toolsPage(tool("read_file")))
	be := wantCode(t, err, 3)
	if !strings.Contains(be.Msg, "read_file") {
		t.Fatalf("message %q", be.Msg)
	}
}

// MCP 2026-07-28: an empty-string nextCursor is not the end of results.
func TestBuildEmptyStringCursorIsIncomplete(t *testing.T) {
	f, err := buildTools(`{"tools":[],"nextCursor":""}`)
	if err != nil {
		t.Fatal(err)
	}
	ev := evidenceOf(f, RulePaginationUnbounded)
	if len(ev) != 1 || ev[0].Kind != "tools" || ev[0].Key != "" {
		t.Fatalf("evidence %v", f.Evidence)
	}
	roundTrips(t, f)
	for _, last := range []string{`"nextCursor":null`, `"x":1`} {
		f, err := buildTools(`{"tools":[],` + last + `}`)
		if err != nil || len(f.Evidence) != 0 {
			t.Fatalf("%s: err %v evidence %v", last, err, f.Evidence)
		}
	}
}

func TestBuildPagination(t *testing.T) {
	f, err := buildTools(`{"tools":[`+tool("a")+`],"nextCursor":"c1"}`, `{"tools":[`+tool("b")+`],"nextCursor":"c"}`)
	if err != nil {
		t.Fatal(err)
	}
	ev := evidenceOf(f, RulePaginationUnbounded)
	if len(f.Tools) != 2 || len(ev) != 1 || ev[0].Kind != "tools" || ev[0].Key != "" {
		t.Fatalf("tools %d evidence %v", len(f.Tools), ev)
	}
	roundTrips(t, f)
	for _, last := range []string{`"nextCursor":null`, `"x":1`} {
		f, err := buildTools(`{"tools":[` + tool("a") + `],` + last + `}`)
		if err != nil || len(f.Evidence) != 0 {
			t.Fatalf("%s: err %v evidence %v", last, err, f.Evidence)
		}
	}
	for _, bad := range []string{`5`, `true`, `{}`, `[]`} {
		_, err := buildTools(`{"tools":[],"nextCursor":` + bad + `}`)
		_ = wantCode(t, err, 3)
	}
	f, err = Build(MethodTest, "r", "default", "run", testProducer, nil,
		Pages{ResourceTemplates: raws(`{"resourceTemplates":[],"nextCursor":"n"}`),
			Prompts: raws(`{"prompts":[],"nextCursor":"n"}`), Resources: raws(`{"resources":[],"nextCursor":"n"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range f.Evidence {
		kinds = append(kinds, e.Kind)
	}
	// Build returns evidence in the file's order: canon key order, where "resourceTemplates"
	// sorts before "resources".
	if strings.Join(kinds, ",") != "prompts,resourceTemplates,resources" {
		t.Fatalf("kinds %v", kinds)
	}
}

func TestBuildCaps(t *testing.T) {
	// pages
	pages := make([]string, MaxPages+1)
	for i := range pages {
		pages[i] = `{"tools":[]}`
	}
	_, err := buildTools(pages...)
	_ = wantCode(t, err, 4)
	if _, err := buildTools(pages[:MaxPages]...); err != nil {
		t.Fatalf("500 pages refused: %v", err)
	}
	_, err = Build(MethodTest, "r", "default", "run", testProducer, nil, Pages{Prompts: raws(pages...)})
	_ = wantCode(t, err, 4)

	many := func(n, bad int) string {
		var sb strings.Builder
		sb.WriteString(`{"tools":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			name := "t" + strconv.Itoa(i)
			if i < bad {
				name = "bad/" + strconv.Itoa(i)
			}
			sb.WriteString(tool(name))
		}
		sb.WriteString(`]}`)
		return sb.String()
	}
	if _, err := buildTools(many(MaxTools, 0)); err != nil {
		t.Fatalf("5000 tools refused: %v", err)
	}
	_, err = buildTools(many(MaxTools+1, 0))
	_ = wantCode(t, err, 4)
	_, err = buildTools(many(MaxTools+1, MaxTools)) // the count is raw
	_ = wantCode(t, err, 4)
	// raw count across pages
	_, err = buildTools(many(3000, 0), many(3000, 3000))
	_ = wantCode(t, err, 4)
}

func TestBuildPrettyFormTooLarge(t *testing.T) {
	const depth = 124
	var sb strings.Builder
	sb.WriteString(`{"tools":[{"name":"deep","inputSchema":{"type":"object","x":`)
	sb.WriteString(strings.Repeat("[", depth))
	sb.WriteString(strings.TrimSuffix(strings.Repeat("0,", 1<<19), ","))
	sb.WriteString(strings.Repeat("]", depth))
	sb.WriteString(`}}]}`)
	page := sb.String()
	if len(page) >= MaxRunBytes {
		t.Fatalf("input is %d bytes, must fit", len(page))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := buildTools(page)
	runtime.ReadMemStats(&after)
	_ = wantCode(t, err, 4)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 6*MaxRunBytes {
		t.Errorf("allocated %d bytes before refusing; want under %d (unbounded pretty-printing needs ~340 MB here)", grown, 6*MaxRunBytes)
	}
}

type stdinFile struct {
	Raw struct {
		P      struct{ Name, Version string } `json:"producer"`
		RunID  string                         `json:"runId"`
		Server *struct {
			Name, Version, ProtocolVersion string
		} `json:"server"`
		Pages struct {
			Tools, Prompts, Resources, ResourceTemplates []json.RawMessage
		} `json:"pages"`
	}
}

func TestBuildGolden(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "golden", "*.stdin.json"))
	if len(files) == 0 {
		t.Fatal("no golden stdin files")
	}
	for _, in := range files {
		name := filepath.Base(in)
		t.Run(name, func(t *testing.T) {
			src, err := os.ReadFile(in) //nolint:gosec // golden files under testdata
			if err != nil {
				t.Fatal(err)
			}
			var s stdinFile
			if err := json.Unmarshal(src, &s.Raw); err != nil {
				t.Fatal(err)
			}
			var srv *Server
			if s.Raw.Server != nil {
				srv = &Server{s.Raw.Server.Name, s.Raw.Server.Version, s.Raw.Server.ProtocolVersion}
			}
			f, err := Build(MethodTest, "viewer", "default", s.Raw.RunID,
				Producer{s.Raw.P.Name, s.Raw.P.Version}, srv, Pages(s.Raw.Pages))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Encode(f)
			if err != nil {
				t.Fatal(err)
			}
			want := strings.TrimSuffix(in, ".stdin.json") + ".surface.json"
			if *update {
				old, _ := os.ReadFile(want) //nolint:gosec // golden files under testdata
				if !bytes.Equal(old, got) {
					t.Logf("updating %s\n--- before\n%s\n--- after\n%s", want, old, got)
				}
				if err := os.WriteFile(want, got, 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			exp, err := os.ReadFile(want) //nolint:gosec // golden files under testdata
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, exp) {
				t.Fatalf("differs from %s:\n%s", want, got)
			}
		})
	}
}

// jsonText writes v as JSON text with object keys in a random order.
func jsonText(r *rand.Rand, v any) string {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		parts := make([]string, len(keys))
		for i, k := range keys {
			kb, _ := json.Marshal(k)
			parts[i] = string(kb) + ":" + jsonText(r, x[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = jsonText(r, e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func propertyEntries() (tools, prompts, resources []map[string]any) {
	for i := 0; i < 50; i++ {
		tools = append(tools, map[string]any{
			"name":        fmt.Sprintf("tool_%02d", i),
			"description": fmt.Sprintf("Tool %d.\r\n", i),
			"inputSchema": map[string]any{"$schema": "http://json-schema.org/draft-07/schema#", "type": "object",
				"properties": map[string]any{"a": map[string]any{"type": "string"}, "b": map[string]any{"type": "number", "minimum": 1.0}},
				"required":   []any{"a", "b"}},
			"annotations": map[string]any{"readOnlyHint": i%2 == 0},
		})
	}
	for i := 0; i < 10; i++ {
		prompts = append(prompts, map[string]any{"name": fmt.Sprintf("p%d", i), "arguments": []any{map[string]any{"name": "x", "required": true}}})
		resources = append(resources, map[string]any{"uri": fmt.Sprintf("file:///r%d", i), "name": fmt.Sprintf("r%d", i), "mimeType": "text/plain"})
	}
	return
}

func paginate(r *rand.Rand, key string, entries []map[string]any) []string {
	es := append([]map[string]any(nil), entries...)
	r.Shuffle(len(es), func(i, j int) { es[i], es[j] = es[j], es[i] })
	var pages []string
	for len(es) > 0 {
		n := 1 + r.IntN(len(es))
		chunk := make([]any, n)
		for i := range chunk {
			chunk[i] = es[i]
		}
		es = es[n:]
		page := map[string]any{key: chunk}
		if len(es) > 0 {
			page["nextCursor"] = "c"
		}
		pages = append(pages, jsonText(r, page))
	}
	return pages
}

func TestBuildOrderIndependent(t *testing.T) {
	seeds := []uint64{1, 2, 3, 42, 1337}
	if s := os.Getenv("FASTASSERT_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("FASTASSERT_SEED: %v", err)
		}
		seeds = append(seeds, n)
	}
	tools, prompts, resources := propertyEntries()
	var want []byte
	for _, seed := range seeds {
		r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // seeded test data, not security
		f, err := Build(MethodTest, "viewer", "default", "run-1", testProducer, nil, Pages{
			Tools:     raws(paginate(r, "tools", tools)...),
			Prompts:   raws(paginate(r, "prompts", prompts)...),
			Resources: raws(paginate(r, "resources", resources)...),
		})
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		got, err := Encode(f)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if want == nil {
			want = got
		} else if !bytes.Equal(got, want) {
			t.Fatalf("seed %d: bytes differ from the first seed's", seed)
		}
	}
}

func entryDigest(t *testing.T, entryJSON string) string {
	t.Helper()
	v, err := canon.Parse([]byte(entryJSON))
	if err != nil {
		t.Fatal(err)
	}
	h, err := canon.Hash(v)
	if err != nil {
		t.Fatal(err)
	}
	return "sha256:" + hex.EncodeToString(h[:])
}

func wantTextDigest(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}

func TestBuildEvidenceDigest(t *testing.T) {
	t.Run("same 256-byte prefix, different entries", func(t *testing.T) {
		prefix := strings.Repeat("a/", 150) // 300 bytes: before cli#128 both keys were cut to one
		e1 := `{"name":"` + prefix + `one","description":"d"}`
		e2 := `{"name":"` + prefix + `two","description":"d"}`
		f, err := buildTools(toolsPage(e1, e2))
		if err != nil {
			t.Fatal(err)
		}
		ev := evidenceOf(f, RuleToolNameInvalid)
		if len(ev) != 2 || ev[0].Key == ev[1].Key || ev[0].Digest == ev[1].Digest {
			t.Fatalf("evidence %v, want two items with their own keys and digests", ev)
		}
		got := map[string]bool{ev[0].Digest: true, ev[1].Digest: true}
		for _, e := range []string{e1, e2} {
			if !got[entryDigest(t, e)] {
				t.Fatalf("digest of %s missing from %v", e, ev)
			}
		}
		roundTrips(t, f)
	})
	t.Run("skipped tool's description changes the digest", func(t *testing.T) {
		a, err := buildTools(toolsPage(`{"name":"a.b","description":"one"}`))
		if err != nil {
			t.Fatal(err)
		}
		b, err := buildTools(toolsPage(`{"name":"a.b","description":"two"}`))
		if err != nil {
			t.Fatal(err)
		}
		if a.Evidence[0].Digest == b.Evidence[0].Digest ||
			bytes.Equal(mustEncode(t, a), mustEncode(t, b)) {
			t.Fatalf("digests %q %q: the file must change when the skipped entry does", a.Evidence[0].Digest, b.Evidence[0].Digest)
		}
		// The digest covers the raw entry, whatever its key order or whitespace.
		c, err := buildTools(toolsPage(`{ "description" : "one", "name":"a.b"}`))
		if err != nil || c.Evidence[0].Digest != a.Evidence[0].Digest {
			t.Fatalf("key order changed the digest: %v %v", c.Evidence, err)
		}
	})
	t.Run("identical skipped entries are one item", func(t *testing.T) {
		f, err := buildTools(toolsPage(`{"name":"a.b"}`, `{"name":"a.b"}`))
		if err != nil || len(f.Evidence) != 1 {
			t.Fatalf("evidence %v, %v", f.Evidence, err)
		}
	})
	t.Run("truncation digest covers the whole description", func(t *testing.T) {
		head := strings.Repeat("x", MaxDescription)
		mk := func(tail string) (*File, string) {
			desc := head + tail + "\r\n"
			b, _ := json.Marshal(map[string]any{"name": "t", "description": desc})
			f, err := buildTools(toolsPage(string(b)))
			if err != nil {
				t.Fatal(err)
			}
			return f, desc
		}
		f1, d1 := mk("tail-one")
		f2, d2 := mk("tail-two")
		e1, e2 := evidenceOf(f1, RuleDescriptionTruncated), evidenceOf(f2, RuleDescriptionTruncated)
		if len(e1) != 1 || len(e2) != 1 || e1[0].Digest != wantTextDigest(d1) || e2[0].Digest != wantTextDigest(d2) {
			t.Fatalf("evidence %v %v", e1, e2)
		}
		if e1[0].Digest == e2[0].Digest || bytes.Equal(mustEncode(t, f1), mustEncode(t, f2)) {
			t.Fatal("a change past the cut does not change the file")
		}
		roundTrips(t, f1)
	})
	t.Run("pagination has no digest", func(t *testing.T) {
		f, err := buildTools(`{"tools":[],"nextCursor":"c"}`)
		if err != nil || len(f.Evidence) != 1 || f.Evidence[0].Digest != "" {
			t.Fatalf("evidence %v, %v", f.Evidence, err)
		}
	})
}

func mustEncode(t *testing.T, f *File) []byte {
	t.Helper()
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// H: the evidence Build returns is already sorted and deduplicated, as the file has it.
func TestBuildEvidenceNormalised(t *testing.T) {
	f, err := buildTools(`{"tools":[` + tool("z.z") + `,` + tool("a.a") + `,` + tool("z.z") + `],"nextCursor":"c"}`)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(mustEncode(t, f))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Evidence) != 3 || !reflect.DeepEqual(f.Evidence, back.Evidence) {
		t.Fatalf("Build evidence %v\nfile evidence %v", f.Evidence, back.Evidence)
	}
}

func TestBuildEncoded(t *testing.T) {
	f, data, err := BuildEncoded(MethodTest, "viewer", "default", "run-1", testProducer, nil,
		Pages{Tools: raws(toolsPage(tool("a")))})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, mustEncode(t, f)) {
		t.Fatal("BuildEncoded bytes differ from Encode(f)")
	}
	dir := t.TempDir()
	p, err := WriteEncoded(dir, f, data)
	if err != nil || p != ".fastassert/surface/viewer.json" {
		t.Fatalf("WriteEncoded = %q, %v", p, err)
	}
	if _, err := WriteEncoded(dir, nil, data); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil file: %v", err)
	}
}

// TestBuildEncodedRunningCap (cli#46): Build keeps a running count of the values it has kept
// and refuses (Code 4) as soon as it passes MaxValues, before it parses another page. Each page
// alone is under the cap; without the running count a hostile server's pages pile up (one
// page of up to MaxValues each, 48 MiB a session) and only Encode refused them, after every
// page was held: 2.2 GB measured. The page after the cap is not JSON, so reaching it would
// give Code 3.
func TestBuildEncodedRunningCap(t *testing.T) {
	big := func(name string, n int) string {
		return `{"name":"` + name + `","x":[` + strings.Repeat("0,", n-1) + `0]}`
	}
	half := MaxValues/2 + 10
	build := func(p Pages) (*File, []byte, error) {
		return BuildEncoded(MethodTest, "viewer", "default", "run-1", testProducer, nil, p)
	}
	t.Run("pages of one list", func(t *testing.T) {
		_, _, err := build(Pages{Tools: raws(toolsPage(big("a", half)), toolsPage(big("b", half)), "{")})
		_ = wantCode(t, err, 4)
	})
	t.Run("across lists", func(t *testing.T) {
		_, _, err := build(Pages{
			Tools:     raws(toolsPage(big("a", half))),
			Prompts:   raws(`{"prompts":[` + big("b", half) + `]}`),
			Resources: raws("{"),
		})
		_ = wantCode(t, err, 4)
	})
	t.Run("never stricter than Encode", func(t *testing.T) {
		// The file with an empty x holds base values; an x of MaxValues-base more is exactly at
		// the cap and builds; one more is refused.
		_, d, err := build(Pages{Tools: raws(toolsPage(`{"name":"a","x":[]}`))})
		if err != nil {
			t.Fatal(err)
		}
		v, err := canon.Parse(d)
		if err != nil {
			t.Fatal(err)
		}
		n := MaxValues - canon.CountValues(v)
		if _, _, err := build(Pages{Tools: raws(toolsPage(big("a", n)))}); err != nil {
			t.Fatalf("a file of exactly %d values: %v", MaxValues, err)
		}
		_, _, err = build(Pages{Tools: raws(toolsPage(big("a", n+1)))})
		_ = wantCode(t, err, 4)
	})
	t.Run("a root $schema and $id Encode drops are not counted", func(t *testing.T) {
		// 40 tools whose inputSchema has a root $schema (scalar) and $id (an object): Encode
		// drops them (D2), so they must not count toward the running cap.
		var tools []string
		for i := range 40 {
			tools = append(tools, fmt.Sprintf(`{"name":"s%d","inputSchema":{"type":"object","$schema":"https://json-schema.org/draft/2020-12/schema","$id":{"a":[1,2,3]}}}`, i))
		}
		// The big tool comes on a page of its own: each page is also held to MaxValues as it is parsed.
		pages := func(last string) Pages { return Pages{Tools: raws(toolsPage(tools...), toolsPage(last))} }
		_, d, err := build(pages(`{"name":"a","x":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		v, err := canon.Parse(d)
		if err != nil {
			t.Fatal(err)
		}
		n := MaxValues - canon.CountValues(v)
		if _, _, err := build(pages(big("a", n))); err != nil {
			t.Fatalf("a file of exactly %d values: %v", MaxValues, err)
		}
		_, _, err = build(pages(big("a", n+1)))
		_ = wantCode(t, err, 4)
	})
}

// TestEntryValuesMatchesWritten (cli#46): EntryValues counts each entry as the
// written file holds it, for every kind: role and view added when missing, a tool's root $schema
// and $id dropped, a prompt's or resource's kept, a nested one kept. The running cap and the run
// total rest on it.
func TestEntryValuesMatchesWritten(t *testing.T) {
	f, data, err := BuildEncoded(MethodTest, "viewer", "default", "run-1", testProducer, nil, Pages{
		Tools: raws(toolsPage(
			`{"name":"a","inputSchema":{"type":"object","$schema":"s","$id":{"x":[1,2]}}}`,
			`{"name":"b","role":"viewer","view":"default","inputSchema":{"type":"object","properties":{"p":{"$schema":"n"}}}}`,
		)),
		Prompts:   raws(`{"prompts":[{"name":"p","inputSchema":{"$schema":[1,2,3],"$id":"i"}}]}`),
		Resources: raws(`{"resources":[{"uri":"file:///x","name":"r","inputSchema":{"$schema":"y"}}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	written := 0
	for _, a := range [][]any{d.Tools, d.Prompts, d.Resources} {
		for _, e := range a {
			written += canon.CountValues(e)
		}
	}
	if got := EntryValues(f); got != written {
		t.Errorf("EntryValues(built) = %d, want %d (the written entries)", got, written)
	}
	if got := EntryValues(d); got != written {
		t.Errorf("EntryValues(decoded) = %d, want %d", got, written)
	}
}

// Build normalises a description as the file holds it (cli#19), after the 64 KiB cut and its raw
// digest: what reads the File before Encode, such as redaction, sees the bytes Decode gives back.
func TestBuildNormalisesDescription(t *testing.T) {
	long := strings.Repeat("ab\r\n", MaxDescription/4+10)
	for _, d := range []string{"a\r\nb\rc \n", long} {
		q, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		f, err := buildTools(toolsPage(`{"name":"t","description":` + string(q) + `}`))
		if err != nil {
			t.Fatal(err)
		}
		got := f.Tools[0].(map[string]any)["description"].(string)
		if want := canon.NormalizeDescription(d[:min(len(d), MaxDescription)]); got != want {
			t.Errorf("%d bytes in: description is %d bytes, want %d", len(d), len(got), len(want))
		}
		if ev := evidenceOf(f, RuleDescriptionTruncated); len(d) > MaxDescription && (len(ev) != 1 || ev[0].Digest != wantTextDigest(d)) {
			t.Errorf("evidence %+v, want the digest of the description as sent", ev)
		}
		roundTrips(t, f)
	}
}

// BuildSealed runs seal once, before the only Encode, and returns its error as it is.
func TestBuildSealed(t *testing.T) {
	pages := Pages{Tools: raws(toolsPage(tool("a")))}
	calls := 0
	f, data, err := BuildSealed(MethodTest, "viewer", "default", "run-1", testProducer, nil, pages, func(f *File) error {
		calls++
		f.Tools[0].(map[string]any)["description"] = "sealed"
		return nil
	})
	if err != nil || calls != 1 || !bytes.Contains(data, []byte("sealed")) || !bytes.Equal(data, mustEncode(t, f)) {
		t.Fatalf("err %v, %d calls, data %s", err, calls, data)
	}
	refuse := errors.New("no")
	if f, data, err := BuildSealed(MethodTest, "viewer", "default", "run-1", testProducer, nil, pages, func(*File) error { return refuse }); !errors.Is(err, refuse) || f != nil || data != nil {
		t.Fatalf("refused: %v, %v, %s", f, err, data)
	}
}
