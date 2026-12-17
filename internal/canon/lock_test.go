package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden .lock files (show the diff to the user)")

// TestGolden: each testdata/golden/<case>.in.json canonicalises to exactly <case>.lock, and a
// .lock file is a fixed point. The .lock bytes are the contract the helpers and CI rely on.
func TestGolden(t *testing.T) {
	dir := filepath.Join("testdata", "golden")
	golden := os.DirFS(dir)
	ins, err := fs.Glob(golden, "*.in.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(ins) < 6 {
		t.Fatalf("found %d golden inputs, want at least 6", len(ins))
	}
	for _, in := range ins {
		name := strings.TrimSuffix(in, ".in.json")
		t.Run(name, func(t *testing.T) {
			src, err := fs.ReadFile(golden, in)
			if err != nil {
				t.Fatal(err)
			}
			got, err := CanonicalLock(src)
			if err != nil {
				t.Fatalf("CanonicalLock: %v", err)
			}
			goldenName := name + ".lock"
			goldenPath := filepath.Join(dir, goldenName)
			if *update {
				root, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				err = root.WriteFile(goldenName, got, 0o600)
				_ = root.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			want, err := fs.ReadFile(golden, goldenName)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("bytes differ from %s\n--- got ---\n%s\n--- want ---\n%s", goldenPath, got, want)
			}
			again, err := CanonicalLock(want)
			if err != nil || !bytes.Equal(again, want) {
				t.Fatalf("%s is not a fixed point (err %v)\n%s", goldenPath, err, again)
			}
		})
	}
}

func TestCanonicalLockRejects(t *testing.T) {
	base := func(extra string) string {
		return `{"schemaVersion":1,"method":"test","server":{"name":"s"},"roles":["viewer","admin"]` + extra + `}`
	}
	tool := func(role, view, name string) string {
		v := ""
		if view != "" {
			v = `,"view":"` + view + `"`
		}
		return `{"role":"` + role + `"` + v + `,"name":"` + name + `","description":"d","inputSchema":{"type":"object"}}`
	}
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"unknown top-level key", base(`,"surfaceHash":"abc"`), ErrUnknownKey},
		{"schemaVersion 2", strings.Replace(base(""), `"schemaVersion":1`, `"schemaVersion":2`, 1), ErrSchemaVersion},
		{"schemaVersion missing", `{"method":"test","roles":["a"]}`, ErrSchemaVersion},
		// cli#86: the version is checked before unknown keys, so a newer file names the upgrade.
		{"schemaVersion 2 with a new key", strings.Replace(base(`,"instructions":[]`), `"schemaVersion":1`, `"schemaVersion":2`, 1), ErrNewerVersion},
		{"schemaVersion 2 is newer", strings.Replace(base(""), `"schemaVersion":1`, `"schemaVersion":2`, 1), ErrNewerVersion},
		{"schemaVersion 1.5 is not newer", strings.Replace(base(""), `"schemaVersion":1`, `"schemaVersion":1.5`, 1), ErrSchemaVersion},
		{"schemaVersion 0", strings.Replace(base(""), `"schemaVersion":1`, `"schemaVersion":0`, 1), ErrSchemaVersion},
		{"duplicate tool", base(`,"tools":[` + tool("admin", "", "x") + `,` + tool("admin", "default", "x") + `]`), ErrDuplicateEntry},
		{"role not declared", base(`,"tools":[` + tool("owner", "", "x") + `]`), ErrUnknownRole},
		{"tools not an array", base(`,"tools":{}`), ErrShape},
		{"tool not an object", base(`,"tools":[1]`), ErrShape},
		{"roles duplicate", strings.Replace(base(""), `["viewer","admin"]`, `["viewer","viewer"]`, 1), ErrShape},
		{"roles empty", strings.Replace(base(""), `["viewer","admin"]`, `[]`, 1), ErrShape},
		{"roles missing", `{"schemaVersion":1,"method":"test"}`, ErrShape},
		{"name not a string", base(`,"tools":[{"role":"admin","name":1}]`), ErrShape},
		{"resource without uri or uriTemplate", base(`,"resources":[{"role":"admin","name":"r"}]`), ErrShape},
		{"duplicate resource uri", base(`,"resources":[{"role":"admin","name":"a","uri":"file:///x"},{"role":"admin","name":"b","uri":"file:///x"}]`), ErrDuplicateEntry},
		{"duplicate view", base(`,"views":[{"role":"admin","name":"v"},{"role":"admin","name":"v"}]`), ErrDuplicateEntry},
		{"top level not an object", `[]`, ErrShape},
		{"empty view", base(`,"tools":[` + tool("admin", "", "x") + `,{"role":"admin","view":"","name":"x"}]`), ErrShape},
		{"empty role in roles", strings.Replace(base(""), `["viewer","admin"]`, `["viewer",""]`, 1), ErrShape},
		{"method not a string", strings.Replace(base(""), `"method":"test"`, `"method":5`, 1), ErrShape},
		{"server not an object", strings.Replace(base(""), `"server":{"name":"s"}`, `"server":[]`, 1), ErrShape},
		{"evidence role not declared", base(`,"evidence":[{"role":"owner","ruleId":"MCP-X","kind":"k","key":"a"}]`), ErrUnknownRole},
		{"duplicate evidence", base(`,"evidence":[{"role":"admin","ruleId":"r","kind":"k","key":"a","digest":"sha256:0"},{"role":"admin","view":"default","ruleId":"r","kind":"k","key":"a","digest":"sha256:0"}]`), ErrDuplicateEntry},
		{"evidence empty view", base(`,"evidence":[{"role":"admin","view":"","ruleId":"r","kind":"k","key":"a"}]`), ErrShape},
		{"evidence ruleId missing", base(`,"evidence":[{"role":"admin","kind":"k","key":"a"}]`), ErrShape},
		{"evidence kind not a string", base(`,"evidence":[{"role":"admin","ruleId":"r","kind":1,"key":"a"}]`), ErrShape},
		{"evidence key missing", base(`,"evidence":[{"role":"admin","ruleId":"r","kind":"k"}]`), ErrShape},
		{"evidence digest not a string", base(`,"evidence":[{"role":"admin","ruleId":"r","kind":"k","key":"a","digest":5}]`), ErrShape},
		{"evidence not an array", base(`,"evidence":{}`), ErrShape},
		{"duplicate JSON key", `{"schemaVersion":1,"schemaVersion":1}`, ErrDuplicateKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := CanonicalLock([]byte(tt.in))
			if !errors.Is(err, tt.want) {
				t.Fatalf("CanonicalLock error = %v, want %v\n%s", err, tt.want, out)
			}
		})
	}
}

func TestNormalizeDescription(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Line one\r\nLine two\rLine three  \r\n", "Line one\nLine two\nLine three"},
		{"a  \nb", "a  \nb"},                   // Markdown hard break inside the text is kept
		{"ends zwsp\u200b", "ends zwsp\u200b"}, // zero-width space is not whitespace
		{"ends nbsp\u00a0", "ends nbsp"},       // NBSP is whitespace
		{"bidi\u202e", "bidi\u202e"},           // bidi override is not whitespace
		{"  leading kept", "  leading kept"},
		{"\t\n \r\n", ""},
	}
	for _, tt := range tests {
		if got := NormalizeDescription(tt.in); got != tt.want {
			t.Errorf("NormalizeDescription(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestShuffleProperty (D8): random lockfiles written with random key order, random entry order
// and random whitespace canonicalise to identical bytes. Set FASTASSERT_SEED to replay a seed.
func TestShuffleProperty(t *testing.T) {
	seeds := []uint64{1, 2, 3}
	if s := os.Getenv("FASTASSERT_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("FASTASSERT_SEED: %v", err)
		}
		seeds = []uint64{n}
	}
	for _, seed := range seeds {
		r := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: a seeded, reproducible test generator (D8), not security randomness
		for i := 0; i < 200; i++ {
			lock := genLock(r)
			a, errA := CanonicalLock(shuffleEncode(r, lock))
			b, errB := CanonicalLock(shuffleEncode(r, lock))
			if errA != nil || errB != nil {
				t.Fatalf("seed %d iteration %d: errors %v / %v", seed, i, errA, errB)
			}
			if !bytes.Equal(a, b) {
				t.Fatalf("seed %d iteration %d: shuffled inputs give different bytes\n%s\n---\n%s", seed, i, a, b)
			}
			if c, err := CanonicalLock(a); err != nil || !bytes.Equal(a, c) {
				t.Fatalf("seed %d iteration %d: output is not a fixed point (%v)", seed, i, err)
			}
		}
	}
}

// keyPool mixes ASCII, astral characters and U+FB33, where UTF-16 and byte order disagree.
var keyPool = []string{"type", "a", "B", "$ref", "$defs", "\ufb33", "\U0001F600", "\u00f6", "1", "x y", "\u20ac"}

func genLock(r *rand.Rand) map[string]any {
	roleNames := []string{"viewer", "admin", "owner"}
	roles := []any{}
	for _, n := range roleNames[:1+r.IntN(3)] {
		roles = append(roles, n)
	}
	r.Shuffle(len(roles), func(i, j int) { roles[i], roles[j] = roles[j], roles[i] })
	var tools []any
	seen := map[string]bool{}
	for i := 0; i < r.IntN(6); i++ {
		role := roles[r.IntN(len(roles))].(string)
		view := []string{"default", "repos", ""}[r.IntN(3)]
		name := fmt.Sprintf("tool_%d", r.IntN(4))
		effView := view
		if effView == "" {
			effView = "default" // a missing view canonicalises to "default"
		}
		key := role + "/" + effView + "/" + name
		if seen[key] {
			continue
		}
		seen[key] = true
		t := map[string]any{
			"role":        role,
			"name":        name,
			"description": genText(r),
			"inputSchema": genValue(r, 3),
			"annotations": map[string]any{"readOnlyHint": r.IntN(2) == 0},
		}
		if view != "" {
			t["view"] = view
		}
		tools = append(tools, t)
	}
	return map[string]any{
		"schemaVersion": 1.0,
		"method":        "test",
		"server":        map[string]any{"name": "s", "protocolVersions": []any{"2026-07-28"}},
		"roles":         roles,
		"tools":         tools,
		"evidence":      genEvidence(r, roles),
	}
}

func genEvidence(r *rand.Rand, roles []any) []any {
	var out []any
	seen := map[string]bool{}
	for i := 0; i < r.IntN(6); i++ {
		role := roles[r.IntN(len(roles))].(string)
		view := []string{"default", "repos", ""}[r.IntN(3)]
		effView := view
		if effView == "" {
			effView = "default"
		}
		e := map[string]any{
			"role":   role,
			"ruleId": []string{"MCP02.a", "MCP02.b"}[r.IntN(2)],
			"kind":   []string{"skipped", "cut"}[r.IntN(2)],
			"key":    fmt.Sprintf("k%d", r.IntN(3)),
		}
		if view != "" {
			e["view"] = view
		}
		if r.IntN(2) == 0 {
			e["digest"] = fmt.Sprintf("sha256:%d", r.IntN(2))
		}
		id := fmt.Sprintf("%s/%s/%v/%v/%v/%v", role, effView, e["ruleId"], e["kind"], e["key"], e["digest"])
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, e)
	}
	return out
}

func genText(r *rand.Rand) string {
	parts := []string{"read", " ", "\r\n", "\r", "\n", "\u00a0", "\u200b", "<&>", "\"", "\\", "\t", "\ufb33"}
	var b strings.Builder
	for i := 0; i < r.IntN(8); i++ {
		b.WriteString(parts[r.IntN(len(parts))])
	}
	return b.String()
}

func genValue(r *rand.Rand, depth int) any {
	switch k := r.IntN(7); {
	case depth == 0 || k == 0:
		return []any{nil, true, false, 0.0, 1.0, -1.5, 1e21, 1e-7, 9007199254740993.0, "s\u2028"}[r.IntN(10)]
	case k <= 3:
		m := map[string]any{}
		for i := 0; i < r.IntN(4); i++ {
			m[keyPool[r.IntN(len(keyPool))]] = genValue(r, depth-1)
		}
		return m
	default:
		a := []any{}
		for i := 0; i < r.IntN(3); i++ {
			a = append(a, genValue(r, depth-1))
		}
		return a
	}
}

// shuffleEncode writes v as valid JSON with object keys in random order, top-level arrays of
// entries shuffled, and random insignificant whitespace. Strings go through encoding/json,
// which escapes differently from JCS, so the parser's decoding is exercised too.
func shuffleEncode(r *rand.Rand, v any) []byte {
	var b bytes.Buffer
	ws := func() {
		b.WriteString([]string{"", " ", "\n", "\t", "\r\n  "}[r.IntN(5)])
	}
	var enc func(v any, top bool)
	enc = func(v any, top bool) {
		ws()
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				ws()
				kb, _ := json.Marshal(k)
				b.Write(kb)
				ws()
				b.WriteByte(':')
				val := x[k]
				if top && (k == "tools" || k == "prompts" || k == "resources" || k == "evidence" || k == "views") {
					if arr, ok := val.([]any); ok {
						arr = append([]any(nil), arr...)
						r.Shuffle(len(arr), func(i, j int) { arr[i], arr[j] = arr[j], arr[i] })
						val = arr
					}
				}
				enc(val, false)
			}
			ws()
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, e := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				enc(e, false)
			}
			ws()
			b.WriteByte(']')
		case float64:
			b.WriteString(strconv.FormatFloat(x, []byte{'g', 'e', 'f'}[r.IntN(3)], -1, 64))
		default:
			vb, _ := json.Marshal(x)
			b.Write(vb)
		}
		ws()
	}
	enc(v, true)
	return b.Bytes()
}

// TestCanonicalizeMatchesCanonicalLock: the exported Canonicalize, run on a parsed document,
// gives the same bytes as CanonicalLock, which is the golden .lock file.
func TestCanonicalizeMatchesCanonicalLock(t *testing.T) {
	dir := filepath.Join("testdata", "golden")
	golden := os.DirFS(dir)
	ins, err := fs.Glob(golden, "*.in.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(ins) < 6 {
		t.Fatalf("found %d golden inputs, want at least 6", len(ins))
	}
	for _, in := range ins {
		name := strings.TrimSuffix(in, ".in.json")
		t.Run(name, func(t *testing.T) {
			src, err := fs.ReadFile(golden, in)
			if err != nil {
				t.Fatal(err)
			}
			want, err := fs.ReadFile(golden, name+".lock")
			if err != nil {
				t.Fatal(err)
			}
			v, err := Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			doc, ok := v.(map[string]any)
			if !ok {
				t.Fatal("top level is not an object")
			}
			if err := Canonicalize(doc); err != nil {
				t.Fatalf("Canonicalize: %v", err)
			}
			got, err := Pretty(doc, LockOrder)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("bytes differ from %s.lock\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
			}
		})
	}
}

func TestCanonicalizeDuplicateTool(t *testing.T) {
	src := `{"schemaVersion":1,"roles":["a"],"tools":[{"role":"a","name":"x"},{"role":"a","view":"default","name":"x"}]}`
	v, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := Canonicalize(v.(map[string]any)); !errors.Is(err, ErrDuplicateEntry) {
		t.Fatalf("Canonicalize error = %v, want ErrDuplicateEntry", err)
	}
}
